"""État partagé du graphe LangGraph : le « carnet », source de vérité des agents."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from chainsight.state.models import (
    Asset,
    BlockedAction,
    EvidenceSource,
    Fact,
    Finding,
    Goal,
    Intent,
    Lead,
    Mission,
    StateModel,
)


def merge_by_id[T: StateModel](current: list[T], updates: list[T]) -> list[T]:
    """Reducer : ajoute les nouveaux éléments et remplace ceux dont l'id existe déjà."""
    merged = {item.id: item for item in current}
    merged.update({item.id: item for item in updates})
    return list(merged.values())


def keep_first_pins(current: dict[str, str], updates: dict[str, str]) -> dict[str, str]:
    """Reducer : ajoute les nouveaux hosts, sans jamais modifier une IP déjà épinglée."""
    return {**updates, **current}


def merge_unique(current: list[str], updates: list[str]) -> list[str]:
    """Reducer : ajoute les messages en évitant les doublons."""
    return list(dict.fromkeys([*current, *updates]))


class ChainSightState(BaseModel):
    """État complet d'une exécution."""

    model_config = ConfigDict(extra="forbid")

    # Entrées fournies par l'opérateur.
    scope_text: str  # périmètre brut ; sa version importée est dans `mission.scope`
    target: str  # URL que recon doit explorer
    max_turns: int = Field(default=3, ge=0)  # nombre maximal de passages dans recon

    # Produits par les nœuds. Sans reducer, la dernière valeur écrite remplace l'ancienne.
    mission: Mission | None = None
    turn: int = Field(default=0, ge=0)  # nombre de passages dans le planner
    report: str | None = None

    # Listes fusionnées : un nœud ne renvoie que ses ajouts ou ses mises à jour.
    goals: Annotated[list[Goal], merge_by_id] = Field(default_factory=list)
    intents: Annotated[list[Intent], merge_by_id] = Field(default_factory=list)
    facts: Annotated[list[Fact], merge_by_id] = Field(default_factory=list)
    findings: Annotated[list[Finding], merge_by_id] = Field(default_factory=list)
    assets: Annotated[list[Asset], merge_by_id] = Field(default_factory=list)
    leads: Annotated[list[Lead], merge_by_id] = Field(default_factory=list)
    blocked_actions: Annotated[list[BlockedAction], merge_by_id] = Field(default_factory=list)

    # Sécurité réseau.
    dns_pins: Annotated[dict[str, str], keep_first_pins] = Field(default_factory=dict)  # host -> IP
    warnings: Annotated[list[str], merge_unique] = Field(default_factory=list)

    def has_unproven_goal(self, store: EvidenceSource) -> bool:
        """Indique s'il reste au moins un Goal sans preuve vérifiée dans le coffre."""
        return any(not goal.is_proven(store) for goal in self.goals)
