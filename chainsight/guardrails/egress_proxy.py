"""EgressProxy : décide si une connexion sortante est permise. Tout est refusé par défaut.

Logique pure : aucun socket n'est ouvert et la résolution DNS est injectée.

Ordre des contrôles, le premier refus arrêtant tout :
1. métadonnées cloud (toujours refusées) ;
2. IP non publique écrite en clair ;
3. ScopeGate, avant le DNS pour ne jamais résoudre un host hors périmètre ;
4. résolution unique et épinglage de l'IP ;
5. contrôle de l'IP épinglée.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

from chainsight.guardrails.scope_gate import ScopeGate
from chainsight.state.models import normalize_host, split_url

# Fonction injectée : host -> liste d'IP. Une liste vide ou une OSError signale un échec.
Resolver = Callable[[str], list[str]]

# Refus codé en dur : ni le scope ni le mode labo ne peuvent le lever.
METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "fd00:ec2::254"})

# Seule plage IPv6 publique. Le reste est local, multicast, réservé ou de transition.
_IPV6_GLOBAL_UNICAST = ip_network("2000::/3")

# Plages utilisables par un labo. `is_private` serait trop large : il accepte par exemple
# 2002::/16 (6to4), dont les adresses peuvent cacher l'IPv4 des métadonnées cloud.
_LAB_RANGES = [
    ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


@dataclass(frozen=True)
class EgressDecision:
    """Résultat d'un contrôle, avec sa raison."""

    allowed: bool
    reason: str
    warning: str | None = None  # message pour l'opérateur, si une exception a été utilisée


class EgressProxy:
    """Combine sécurité réseau, périmètre approuvé et épinglage DNS."""

    def __init__(
        self,
        scope_gate: ScopeGate,
        resolver: Resolver,
        dns_pins: Mapping[str, str] | None = None,
        lab_allowlist: Sequence[str] = (),
    ) -> None:
        """Prépare le proxy.

        `dns_pins` contient les IP déjà épinglées pendant la mission.
        `lab_allowlist` liste les IP ou CIDR privés d'un labo local. Vide = mode strict.
        """
        self._scope_gate = scope_gate
        self._resolver = resolver
        self._dns_pins = dict(dns_pins or {})
        self._lab_networks = [ip_network(value) for value in lab_allowlist]

        # Une plage comme 0.0.0.0/0 viderait le double verrou de son sens.
        for network in self._lab_networks:
            if not _is_lab_range(network):
                raise ValueError(f"lab_allowlist : {network} n'est pas une plage locale")

    @property
    def dns_pins(self) -> dict[str, str]:
        """Copie des épinglages host -> IP, à enregistrer dans l'état."""
        return dict(self._dns_pins)

    def check(self, host_or_ip: str, port: int | None = None) -> EgressDecision:
        """Contrôle une connexion vers un host ou une IP."""
        try:
            host = normalize_host(host_or_ip)
        except ValueError as error:
            return _deny(str(error))
        if port is None:
            return self._decide(host, scope_target=host)
        if not 1 <= port <= 65535:
            return _deny(f"port invalide : {port}")

        # Une IPv6 doit être entre crochets pour être suivie d'un port.
        authority = f"[{host}]" if ":" in host else host
        return self._decide(host, scope_target=f"{authority}:{port}")

    def check_url(self, url: str) -> EgressDecision:
        """Contrôle une URL complète : le scope tient compte du schéma et du chemin."""
        try:
            host = split_url(url).host
        except ValueError as error:
            return _deny(f"URL refusée : {error}")
        return self._decide(host, scope_target=url)

    def resolve_and_pin(self, host: str) -> str | None:
        """Résout un host une seule fois, puis renvoie toujours la même IP.

        Renvoie None si la résolution échoue. Rien n'est alors épinglé.
        """
        host = normalize_host(host)
        if _is_ip(host):
            return host
        if host not in self._dns_pins:
            try:
                ips = [str(ip_address(normalize_host(ip))) for ip in self._resolver(host)]
            except (OSError, ValueError):  # échec DNS ou réponse qui n'est pas une IP
                return None
            if not ips:
                return None
            # Une seule IP interdite suffit à refuser le host : on l'épingle en priorité.
            refused = (ip for ip in ips if not self._check_ip(host, ip).allowed)
            self._dns_pins[host] = next(refused, ips[0])
        return self._dns_pins[host]

    def _decide(self, host: str, scope_target: str) -> EgressDecision:
        """Applique tous les contrôles, dans l'ordre décrit en tête de module."""
        if host in METADATA_HOSTS:
            return _deny(f"métadonnées cloud interdites : {host}")
        if _is_ip(host) and not _is_public(host) and not self._is_in_lab(host):
            return _deny(f"IP non publique interdite : {host}")
        if not self._scope_gate.is_allowed(scope_target):
            return _deny(f"hors du périmètre approuvé : {scope_target}")

        ip = self.resolve_and_pin(host)
        if ip is None:
            return _deny(f"résolution DNS impossible : {host}")
        return self._check_ip(host, ip)

    def _check_ip(self, host: str, ip: str) -> EgressDecision:
        """Contrôle l'IP réellement contactée pour un host déjà accepté par le ScopeGate."""
        if ip in METADATA_HOSTS:
            return _deny(f"métadonnées cloud interdites : {host} → {ip}")

        # Si la cible est elle-même une IP, le ScopeGate vient déjà de l'accepter.
        is_direct_ip = ip == host
        if not is_direct_ip and self._scope_gate.is_excluded(ip):
            return _deny(f"IP exclue du périmètre : {host} → {ip}")
        if _is_public(ip):
            return EgressDecision(allowed=True, reason=f"cible autorisée : {host} → {ip}")

        # Double verrou du labo : l'IP doit être dans lab_allowlist ET dans le scope approuvé.
        if not self._is_in_lab(ip):
            return _deny(f"IP non publique interdite : {host} → {ip}")
        if not is_direct_ip and not self._scope_gate.is_allowed(ip):
            return _deny(f"IP de labo absente du périmètre approuvé : {host} → {ip}")
        return EgressDecision(
            allowed=True,
            reason=f"cible de labo autorisée : {host} → {ip}",
            warning=f"LAB : IP privée {ip} autorisée explicitement par l'opérateur",
        )

    def _is_in_lab(self, ip: str) -> bool:
        """Indique si l'opérateur a listé cette IP dans `lab_allowlist`."""
        return any(ip_address(ip) in network for network in self._lab_networks)


def _deny(reason: str) -> EgressDecision:
    """Crée une décision de refus."""
    return EgressDecision(allowed=False, reason=reason)


def _is_ip(host: str) -> bool:
    """Distingue une IP d'un nom de domaine."""
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _is_lab_range(network: IPv4Network | IPv6Network) -> bool:
    """Indique si le réseau est entièrement contenu dans une plage de labo."""
    return any(
        network.version == lab_range.version and network.subnet_of(lab_range)
        for lab_range in _LAB_RANGES
    )


def _is_public(ip: str) -> bool:
    """Indique si l'IP est publique, donc ni privée, ni locale, ni multicast, ni réservée."""
    address: IPv4Address | IPv6Address = ip_address(ip)
    if isinstance(address, IPv6Address):
        # Une adresse 6to4 contient une IPv4 qui pourrait être privée : on la refuse.
        if address not in _IPV6_GLOBAL_UNICAST or address.sixtofour:
            return False
    return address.is_global and not address.is_multicast
