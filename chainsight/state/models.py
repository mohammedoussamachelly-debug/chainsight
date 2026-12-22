"""Modèles métier de ChainSight.

Chaîne de preuve : TrafficRecord -> Finding -> Goal.
Un Fact est une observation : il oriente l'exploration mais ne prouve jamais un Goal.

Chaîne d'autorisation : ScopeEntry -> Asset approuvé par l'opérateur -> ScopeGate.
"""

import hashlib
import json
import re
from enum import IntEnum, StrEnum
from ipaddress import IPv6Address, ip_address, ip_network
from typing import Annotated, NamedTuple, Protocol, Self
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)

# Texte contenant au moins un caractère visible. Il n'est pas nettoyé (pas de strip) :
# une citation de preuve doit rester identique à l'original.
NonBlankStr = Annotated[str, StringConstraints(pattern=r"\S")]


# Un label DNS : lettres, chiffres, tirets (sauf aux extrémités) et underscores.
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")

# Un nom finissant par un nombre est une IP déguisée (ex. `2130706433`, `0x7f.1`).
_NUMERIC_ENDING = re.compile(r"(?:.*\.)?(?:[0-9]+|0x[0-9a-f]*)")

DEFAULT_PORTS = {"http": 80, "https": 443}


class UrlParts(NamedTuple):
    """Parties d'une URL utiles au contrôle du périmètre."""

    scheme: str
    host: str
    port: int
    path: str


def normalize_host(host: str) -> str:
    """Renvoie la forme canonique d'un domaine ou d'une IP, sinon lève ValueError."""
    host = host.lower().removesuffix(".")
    try:
        ip = ip_address(host)
    except ValueError:
        if _HOSTNAME.fullmatch(host) and not _NUMERIC_ENDING.fullmatch(host):
            return host
        raise ValueError(f"host invalide : {host!r}") from None

    if isinstance(ip, IPv6Address):
        if ip.scope_id:
            raise ValueError(f"IPv6 avec zone non acceptée : {host!r}")
        # `::ffff:10.0.0.5` désigne la même machine que `10.0.0.5`.
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
    return str(ip)


def split_url(url: str) -> UrlParts:
    """Découpe une URL HTTP(S), sinon lève ValueError si elle est invalide ou ambiguë."""
    # urlsplit supprime certains caractères de contrôle : on les refuse avant.
    if re.search(r"[\s\x00-\x1f\x7f]", url):
        raise ValueError("espace ou caractère de contrôle dans l'URL")

    parts = urlsplit(url)
    if parts.scheme not in DEFAULT_PORTS:
        raise ValueError(f"schéma non accepté : {parts.scheme!r}")
    # `https://exemple.com@evil.com` vise evil.com : cette syntaxe trompeuse est refusée.
    if "@" in parts.netloc:
        raise ValueError("identifiants non acceptés dans l'URL")

    port = DEFAULT_PORTS[parts.scheme] if parts.port is None else parts.port
    return UrlParts(parts.scheme, normalize_host(parts.hostname or ""), port, parts.path or "/")


class StateModel(BaseModel):
    """Base commune : un identifiant, et aucun champ inconnu accepté."""

    model_config = ConfigDict(extra="forbid")

    id: NonBlankStr


class ScopeKind(StrEnum):
    """Forme d'une entrée de périmètre."""

    DOMAIN = "domain"  # exemple.com, sans ses sous-domaines
    WILDCARD = "wildcard"  # *.exemple.com, sans exemple.com lui-même
    CIDR = "cidr"  # 10.0.0.0/24
    URL = "url"  # limite aussi le schéma, le port et le chemin


class ScopeEntry(BaseModel):
    """Règle du périmètre : une inclusion ou une exclusion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: ScopeKind  # déclaré avant `value`, dont la validation en dépend
    value: str
    included: bool = True
    # Message pour l'opérateur, si l'import a rendu la règle plus large que l'original.
    warning: str | None = None

    @field_validator("value")
    @classmethod
    def _normalize_value(cls, value: str, info: ValidationInfo) -> str:
        """Refuse une valeur incohérente avec `kind`, et normalise les autres."""
        match info.data.get("kind"):
            case ScopeKind.DOMAIN:
                return normalize_host(value)
            case ScopeKind.WILDCARD:
                suffix = normalize_host(value.removeprefix("*."))
                # Le point obligatoire empêche d'autoriser tout un TLD avec `*.com`.
                if not value.startswith("*.") or "." not in suffix:
                    raise ValueError(f"wildcard invalide : {value!r}")
                return f"*.{suffix}"
            case ScopeKind.CIDR:
                return str(ip_network(value))
            case ScopeKind.URL:
                split_url(value)
                # Ignorer ces parties élargirait la règle en silence.
                if "?" in value or "#" in value:
                    raise ValueError("une URL de scope ne peut contenir ni `?` ni `#`")
        return value


class Scope(BaseModel):
    """Périmètre importé. Il est seulement proposé : l'approbation est portée par les Assets."""

    model_config = ConfigDict(extra="forbid")

    entries: list[ScopeEntry] = Field(default_factory=list)

    @property
    def included(self) -> list[ScopeEntry]:
        """Entrées à autoriser, sous réserve d'approbation."""
        return [entry for entry in self.entries if entry.included]

    @property
    def excluded(self) -> list[ScopeEntry]:
        """Entrées interdites, sans condition d'approbation."""
        return [entry for entry in self.entries if not entry.included]


class PocLevel(StrEnum):
    """Niveau autorisé par l'opérateur. À distinguer de PoeLevel, le niveau de preuve atteint."""

    SAFE = "safe"  # s'arrête à l'identification (`id`/`whoami`)
    PROOF_OF_IMPACT = "proof_of_impact"  # l'impact peut être démontré, sans rien détruire


class EngagementPolicy(BaseModel):
    """Ce que l'opérateur autorise pendant la mission. Immuable, et restrictive par défaut."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    poc_level: PocLevel = PocLevel.SAFE
    allow_exfiltration: bool = False
    # Déclarer un collecteur ne l'autorise pas : l'EngagementGate vérifie qu'il est dans le scope.
    collector_hosts: tuple[str, ...] = ()
    tester_data_only: bool = True
    approved_by_operator: bool = False  # sans approbation, le niveau `safe` s'applique

    @field_validator("collector_hosts")
    @classmethod
    def _normalize_collectors(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        """Refuse un host invalide, et normalise les autres."""
        return tuple(normalize_host(host) for host in hosts)


class ActionKind(StrEnum):
    """Nature d'une action envisagée."""

    IDENTIFY = "identify"  # `id`, `whoami`
    # Confirmation bénigne (canari, guillemet qui déclenche une erreur).
    # Tout ce qui pourrait altérer une donnée n'est PAS un probe.
    PROBE = "probe"
    EXFILTRATION = "exfiltration"
    DESTRUCTIVE = "destructive"  # DROP, UPDATE/DELETE de masse, pivot
    OTHER = "other"


class DataScope(StrEnum):
    """Propriétaire des données touchées par une action."""

    TESTER = "tester"
    THIRD_PARTY = "third_party"


class Action(BaseModel):
    """Description d'une action à soumettre à l'EngagementGate. Elle n'exécute rien."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: ActionKind
    target_host: str  # aucune contrainte : le gate refuse lui-même un host invalide
    data_scope: DataScope = DataScope.THIRD_PARTY  # dans le doute, le cas le plus restrictif
    # URL complète, si elle est connue : le gate contrôle alors aussi schéma, port et chemin.
    url: str | None = None

    @model_validator(mode="after")
    def _require_a_consistent_url(self) -> Self:
        """Refuse une URL qui ne vise pas `target_host` : le gate contrôlerait deux cibles."""
        if self.url is not None and split_url(self.url).host != normalize_host(self.target_host):
            raise ValueError("`url` et `target_host` désignent deux hosts différents")
        return self


class Mission(StateModel):
    """Mission de test, limitée à un périmètre autorisé."""

    name: NonBlankStr
    scope: Scope
    policy: EngagementPolicy = Field(default_factory=EngagementPolicy)

    @model_validator(mode="after")
    def _require_an_included_entry(self) -> Self:
        """Refuse une mission sans aucune cible."""
        if not self.scope.included:
            raise ValueError("le scope doit contenir au moins une entrée incluse")
        return self


class Asset(StateModel):
    """Élément de la cible (hôte, URL, plage IP...), issu du scope ou découvert."""

    address: NonBlankStr
    scope_entry: ScopeEntry | None = None  # None si l'Asset a été découvert en mission
    approved_by_operator: bool = False


class BlockedAction(StateModel):
    """Action refusée par un garde-fou, conservée pour la traçabilité."""

    target: str  # aucune contrainte : une cible invalide doit pouvoir être tracée
    reason: NonBlankStr


# En-têtes sous forme de paires : un tuple est immuable et accepte les doublons (Set-Cookie).
Headers = tuple[tuple[str, str], ...]


class HttpRequest(BaseModel):
    """Requête envoyée par l'agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    method: NonBlankStr
    url: str
    headers: Headers = ()
    body: str = ""

    @field_validator("url")
    @classmethod
    def _require_a_valid_url(cls, url: str) -> str:
        """Refuse une URL invalide ou ambiguë."""
        split_url(url)
        return url


class HttpResponse(BaseModel):
    """Réponse renvoyée par la cible."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: int = Field(ge=100, le=599)
    headers: Headers = ()
    body: str = ""


def compute_sha256(host: str, request: HttpRequest, response: HttpResponse) -> str:
    """Calcule l'empreinte d'un échange HTTP."""
    # Le JSON délimite chaque champ : deux échanges différents ne peuvent pas donner
    # le même texte, ce qu'une simple concaténation permettrait.
    content = {"host": host, "request": request.model_dump(), "response": response.model_dump()}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class TrafficRecord(StateModel):
    """Échange HTTP scellé. Immuable, car il sert de référence pour vérifier les preuves."""

    model_config = ConfigDict(frozen=True)

    host: NonBlankStr
    request: HttpRequest
    response: HttpResponse
    # Déclaré en dernier : l'empreinte est calculée à partir des champs déjà validés.
    sha256: str = Field(
        default_factory=lambda data: compute_sha256(data["host"], data["request"], data["response"])
    )

    def integrity_ok(self) -> bool:
        """Recalcule l'empreinte et la compare à celle enregistrée."""
        return self.sha256 == compute_sha256(self.host, self.request, self.response)

    def response_contains(self, quote: str) -> bool:
        """Indique si la citation apparaît verbatim dans la réponse de la cible."""
        # La requête est ignorée : l'agent l'écrit lui-même, elle ne peut donc rien prouver.
        # Chaque partie est lue séparément : une citation ne peut pas en chevaucher deux.
        header_lines = [f"{name}: {value}" for name, value in self.response.headers]
        return any(quote in part for part in [self.response.body, *header_lines])


class EvidenceSource(Protocol):
    """Ce qu'un Finding attend du coffre. Évite à `state` d'importer `evidence`."""

    def get(self, ref: str) -> TrafficRecord | None:
        """Renvoie le record, ou None s'il est absent."""
        ...

    def verify_integrity(self, ref: str) -> bool:
        """Indique si le record est présent et intact."""
        ...


class FactSource(StrEnum):
    """Origine d'un Fact."""

    TARGET_RESPONSE = "target_response"  # contenu contrôlé par la cible : non fiable
    TOOL_OUTPUT = "tool_output"


class Fact(StateModel):
    """Observation collectée. Toutes les sources sont légitimes à la création."""

    statement: NonBlankStr
    source: FactSource
    confidence: float = Field(ge=0.0, le=1.0)


class Capability(Fact):
    """Fact particulier : ce que l'agent est désormais capable de faire."""

    grants: NonBlankStr


class PoeLevel(IntEnum):
    """Niveau de preuve d'exploitation (proof of exploitation)."""

    NONE = 0  # aucune preuve
    HINT = 1  # indice : anomalie observée, non confirmée
    PROBABLE = 2  # vulnérabilité probable, pas encore exploitée
    CONFIRMED = 3  # exploitation confirmée, effet contrôlé reproduit
    DEMONSTRATED = 4  # impact démontré (p. ex. `id`/`whoami`), non destructif


class VulnClass(StrEnum):
    """Classe de vulnérabilité."""

    SQLI = "sqli"
    REFLECTED_XSS = "reflected_xss"
    IDOR = "idor"
    SSRF = "ssrf"
    RCE = "rce"
    OTHER = "other"


class ReflectionContext(StrEnum):
    """Endroit de la page où le payload est réfléchi."""

    HTML = "html"  # entre deux balises
    JS = "js"  # dans une chaîne JavaScript
    ATTRIBUTE = "attribute"  # dans un attribut HTML entre guillemets


class EvidenceMode(StrEnum):
    """Façon dont le code vérifie une preuve.

    STUB : seul `verbatim` est implémenté. Les deux autres sont déclarés dès maintenant
    pour les détecteurs à venir (injection aveugle, temporisée), afin d'éviter une
    migration du modèle plus tard.
    """

    VERBATIM = "verbatim"  # la citation apparaît mot pour mot dans la réponse
    DIFFERENTIAL = "differential"  # deux réponses diffèrent (vrai/faux) — non implémenté
    TIMING = "timing"  # la latence trahit la condition — non implémenté


class AxisResult(BaseModel):
    """Résultat d'une des vérifications du Judge."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: NonBlankStr
    passed: bool
    reason: NonBlankStr


class Verdict(BaseModel):
    """Décision du Judge, avec le détail de chaque axe."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted: bool
    axes: list[AxisResult]
    reason: NonBlankStr


class Finding(StateModel):
    """Vulnérabilité présumée, tant que le code n'a pas vérifié ses citations."""

    title: NonBlankStr
    traffic_refs: list[NonBlankStr] = Field(default_factory=list)  # ids de TrafficRecord
    evidence_quotes: list[NonBlankStr] = Field(default_factory=list)
    poe_level: PoeLevel = PoeLevel.NONE  # refuse toute valeur hors de 0..4
    vuln_class: VulnClass = VulnClass.OTHER
    impact: str = ""  # conséquence concrète ; le Judge refuse un impact vide
    reflection_context: ReflectionContext | None = None  # seulement pour une réflexion
    evidence_mode: EvidenceMode = EvidenceMode.VERBATIM  # seul `verbatim` est vérifié
    # Trace de la dernière décision du Judge. Informatif : le Judge réévalue toujours.
    verdict: Verdict | None = None

    def is_verified(self, store: EvidenceSource) -> bool:
        """Vérifie que les records liés sont intacts et que leurs réponses contiennent
        chaque citation verbatim.
        """
        # TODO: modes differential/timing non implémentés (tâche active ultérieure) ;
        # en attendant, ils ne peuvent rien prouver.
        if self.evidence_mode is not EvidenceMode.VERBATIM:
            return False
        # all() vaut True sur une liste vide : sans citation, il n'y a pourtant aucune preuve.
        if not self.evidence_quotes:
            return False
        # Un seul record absent ou altéré suffit à rejeter le Finding.
        if not all(store.verify_integrity(ref) for ref in self.traffic_refs):
            return False

        records = [record for ref in self.traffic_refs if (record := store.get(ref))]
        return all(
            any(record.response_contains(quote) for record in records)
            for quote in self.evidence_quotes
        )


class Goal(StateModel):
    """Objectif de la mission. Seul un Finding accepté par le Judge peut le prouver."""

    description: NonBlankStr
    # Le type exclut déjà les Facts, donc aussi ceux de source `target_response`.
    # Pour savoir si la preuve est valable, il faut appeler `Judge.is_goal_proven`.
    proof: Finding | None = None


class Lead(StateModel):
    """Piste à transformer en Finding : des Facts, des échanges déjà capturés, des citations.

    Les détecteurs lisent des échanges présents dans le coffre et ne font que les
    référencer : aucun échange n'est rejoué ni ré-enregistré ici.
    """

    goal_id: NonBlankStr
    fact_ids: list[NonBlankStr] = Field(min_length=1)  # Facts qui motivent la piste
    title: NonBlankStr
    # Références vers des échanges DÉJÀ enregistrés dans le coffre (lecture seule).
    traffic_refs: list[NonBlankStr] = Field(min_length=1)
    evidence_quotes: list[NonBlankStr] = Field(default_factory=list)
    poe_level: PoeLevel = PoeLevel.NONE
    vuln_class: VulnClass = VulnClass.OTHER
    impact: str = ""
    reflection_context: ReflectionContext | None = None
    evidence_mode: EvidenceMode = EvidenceMode.VERBATIM


class Intent(StateModel):
    """Action envisagée pour faire avancer un Goal."""

    goal_id: NonBlankStr
    description: NonBlankStr
