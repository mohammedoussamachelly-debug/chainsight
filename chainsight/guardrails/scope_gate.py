"""ScopeGate : décide si une cible peut être contactée. Tout est refusé par défaut.

Aucune résolution DNS : la décision porte sur le nom ou l'IP tels qu'ils sont écrits.
"""

import posixpath
from ipaddress import ip_address, ip_network
from urllib.parse import unquote

from chainsight.state import Asset, Scope, ScopeEntry, ScopeKind
from chainsight.state.models import DEFAULT_PORTS, UrlParts, split_url


class ScopeGate:
    """Contrôle les cibles à partir du scope et des approbations de l'opérateur."""

    def __init__(self, scope: Scope, assets: list[Asset]) -> None:
        """Retient les entrées incluses ET approuvées, ainsi que toutes les exclusions."""
        approved = [asset.scope_entry for asset in assets if asset.approved_by_operator]
        # On part du scope : un Asset découvert ne peut donc pas élargir le périmètre.
        self._allowed = [entry for entry in scope.included if entry in approved]
        self._excluded = scope.excluded

    def is_allowed(self, target: str) -> bool:
        """Autorise une cible (host, host:port ou URL) couverte et non exclue."""
        try:
            readings = _possible_readings(target)
        except ValueError:
            return False  # cible illisible ou ambiguë

        # Dans le doute, on refuse : une seule lecture exclue suffit à bloquer,
        # alors qu'une entrée doit couvrir toutes les lectures pour autoriser.
        if any(_covers(entry, reading) for entry in self._excluded for reading in readings):
            return False
        return any(all(_covers(entry, reading) for reading in readings) for entry in self._allowed)

    def is_excluded(self, target: str) -> bool:
        """Indique si une exclusion vise la cible. Une cible illisible compte comme exclue."""
        try:
            readings = _possible_readings(target)
        except ValueError:
            return True
        return any(_covers(entry, reading) for entry in self._excluded for reading in readings)


def _possible_readings(target: str) -> list[UrlParts]:
    """Renvoie toutes les URL que la cible peut désigner."""
    if "://" in target:
        urls = [split_url(target)]
    else:
        # Sans schéma, on n'accepte que host[:port]. `10.0.0.0/24` est donc refusé.
        if any(character in target for character in "/?#"):
            raise ValueError("cible sans schéma avec un chemin")
        # Plusieurs `:` sans crochets : c'est une IPv6.
        is_bare_ipv6 = target.count(":") > 1 and "[" not in target
        host = f"[{target}]" if is_bare_ipv6 else target
        urls = [split_url(f"{scheme}://{host}") for scheme in DEFAULT_PORTS]

    return [url._replace(path=path) for url in urls for path in _path_readings(url.path)]


def _path_readings(path: str) -> list[str]:
    """Renvoie le chemin brut et ses formes décodées, la dernière étant la forme canonique.

    Exemple : `/api/..%2fadmin` peut être compris comme `/admin` par le serveur.
    """
    readings = []
    while True:
        path = path.replace("\\", "/")
        # normpath résout les `..` ; lstrip évite un double slash initial.
        readings += [path, "/" + posixpath.normpath(path).lstrip("/")]
        decoded = unquote(path)
        if decoded == path:
            return readings
        path = decoded


def _covers(entry: ScopeEntry, url: UrlParts) -> bool:
    """Indique si l'entrée de scope couvre l'URL."""
    match entry.kind:
        case ScopeKind.DOMAIN:
            return url.host == entry.value
        case ScopeKind.WILDCARD:
            # On garde le point : `.exemple.com` ne correspond ni à l'apex, ni à `monexemple.com`.
            return url.host.endswith(entry.value.removeprefix("*"))
        case ScopeKind.CIDR:
            return _is_ip_in_network(url.host, entry.value)
        case ScopeKind.URL:
            return _is_under_url(entry, url)


def _is_ip_in_network(host: str, network: str) -> bool:
    """Indique si le host est une IP de la plage. Un nom de domaine n'en fait jamais partie."""
    try:
        return ip_address(host) in ip_network(network)
    except ValueError:
        return False


def _is_under_url(entry: ScopeEntry, url: UrlParts) -> bool:
    """Compare le schéma, le host, le port, puis le préfixe de chemin."""
    allowed = split_url(entry.value)
    if url[:3] != allowed[:3]:
        return False

    prefix = _path_readings(allowed.path)[-1].rstrip("/")
    if not entry.included:
        # Exclusion large, comme dans Burp : `/logout` bloque aussi `/logout-all`.
        return url.path.startswith(prefix)
    # Inclusion par segment entier : `/api` n'autorise pas `/api-interne`.
    return url.path == prefix or url.path.startswith(f"{prefix}/")
