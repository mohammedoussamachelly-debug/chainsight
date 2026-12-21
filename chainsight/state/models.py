"""Modèles métier de ChainSight.

Chaîne de preuve : TrafficRecord -> Finding -> Goal.
Un Fact est une observation : il oriente l'exploration mais ne prouve jamais un Goal.
"""

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# Texte contenant au moins un caractère visible. Il n'est pas nettoyé (pas de strip) :
# une citation de preuve doit rester identique à l'original.
NonBlankStr = Annotated[str, StringConstraints(pattern=r"\S")]


class StateModel(BaseModel):
    """Base commune : un identifiant, et aucun champ inconnu accepté."""

    model_config = ConfigDict(extra="forbid")

    id: NonBlankStr


class Mission(StateModel):
    """Mission de test, limitée à un périmètre autorisé."""

    name: NonBlankStr
    scope: list[NonBlankStr] = Field(min_length=1)


class Asset(StateModel):
    """Élément de la cible découvert pendant la mission (hôte, URL, service...)."""

    address: NonBlankStr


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
