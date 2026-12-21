"""État partagé du graphe LangGraph : le « carnet », source de vérité des agents."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from chainsight.state.models import (
    Asset,
    BlockedAction,
    Fact,
    Finding,
    Goal,
    Intent,
    Mission,
    StateModel,
    TrafficRecord,
)


def merge_by_id[T: StateModel](current: list[T], updates: list[T]) -> list[T]:
    """Reducer : ajoute les nouveaux éléments et remplace ceux dont l'id existe déjà."""
    merged = {item.id: item for item in current}
    merged.update({item.id: item for item in updates})
    return list(merged.values())


class ChainSightState(BaseModel):
    """État complet d'une exécution."""

    model_config = ConfigDict(extra="forbid")

    # Entrées fournies par l'opérateur.
    scope_text: str  # périmètre brut ; sa version importée est dans `mission.scope`
    target: str  # cible que recon doit explorer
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
    traffic: Annotated[list[TrafficRecord], merge_by_id] = Field(default_factory=list)
    blocked_actions: Annotated[list[BlockedAction], merge_by_id] = Field(default_factory=list)

    def has_unproven_goal(self) -> bool:
        """Indique s'il reste au moins un Goal sans preuve vérifiée."""
        return any(not goal.is_proven(self.traffic) for goal in self.goals)
