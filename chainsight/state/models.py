"""Modèles métier de ChainSight.

Chaîne de preuve : TrafficRecord -> Finding -> Goal.
Un Fact est une observation : il oriente l'exploration mais ne prouve jamais un Goal.

Chaîne d'autorisation : ScopeEntry -> Asset approuvé par l'opérateur -> ScopeGate.
"""

import re
from enum import StrEnum
from ipaddress import IPv6Address, ip_address, ip_network
from typing import Annotated, NamedTuple, Self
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


class Mission(StateModel):
    """Mission de test, limitée à un périmètre autorisé."""

    name: NonBlankStr
    scope: Scope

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


class TrafficRecord(StateModel):
    """Échange HTTP capturé. Figé, car il sert de référence pour vérifier les preuves."""

    model_config = ConfigDict(frozen=True)

    request: str
    response: str

    def response_contains(self, quote: str) -> bool:
        """Indique si la citation apparaît verbatim dans la réponse de la cible."""
        # La requête est ignorée : l'agent l'écrit lui-même, elle ne peut donc rien prouver.
        return quote in self.response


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


class Finding(StateModel):
    """Vulnérabilité présumée, tant que le code n'a pas vérifié ses citations."""

    title: NonBlankStr
    traffic_refs: list[NonBlankStr] = Field(default_factory=list)  # ids de TrafficRecord
    evidence_quotes: list[NonBlankStr] = Field(default_factory=list)
    poe_level: int = Field(default=0, ge=0)  # niveau de preuve d'exploitation

    def is_verified(self, traffic: list[TrafficRecord]) -> bool:
        """Vérifie que chaque citation apparaît verbatim dans la réponse d'un TrafficRecord lié."""
        # all() vaut True sur une liste vide : sans citation, il n'y a pourtant aucune preuve.
        if not self.evidence_quotes:
            return False

        linked_records = [record for record in traffic if record.id in self.traffic_refs]
        return all(
            any(record.response_contains(quote) for record in linked_records)
            for quote in self.evidence_quotes
        )


class Goal(StateModel):
    """Objectif de la mission. Seul un Finding vérifié peut le prouver."""

    description: NonBlankStr
    # Le type exclut déjà les Facts, donc aussi ceux de source `target_response`.
    proof: Finding | None = None

    def is_proven(self, traffic: list[TrafficRecord]) -> bool:
        """Recalcule la preuve à partir du trafic, sans se fier à un statut enregistré."""
        return self.proof is not None and self.proof.is_verified(traffic)


class Intent(StateModel):
    """Action envisagée pour faire avancer un Goal."""

    goal_id: NonBlankStr
    description: NonBlankStr
