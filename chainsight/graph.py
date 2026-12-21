"""Graphe LangGraph du squelette.

    START -> orchestrator -> planner -> report -> END
                              ^   |
                              |   v
                              recon

Chaque nœud est une méthode d'un objet. Elle lit l'état et renvoie seulement
les champs à modifier. Tous les nœuds sont des stubs : ni réseau, ni outil réel.
"""

from typing import Any, Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from chainsight.guardrails import ScopeGate, ScopeImporter
from chainsight.state import (
    Asset,
    BlockedAction,
    ChainSightState,
    Fact,
    FactSource,
    Goal,
    Mission,
    Scope,
)

# Mise à jour partielle de l'état, renvoyée par un nœud.
StateUpdate = dict[str, Any]


class Orchestrator:
    """Prépare la mission à partir du périmètre fourni."""

    def start_mission(self, state: ChainSightState) -> StateUpdate:
        """Importe le scope, puis crée la Mission, les Assets approuvés et l'unique Goal."""
        scope = ScopeImporter().from_list(state.scope_text)
        mission = Mission(id="mission-1", name="Mission de démonstration", scope=scope)
        goal = Goal(id="goal-1", description="Prouver une vulnérabilité dans le périmètre")
        return {"mission": mission, "goals": [goal], "assets": self._approve(scope)}

    def _approve(self, scope: Scope) -> list[Asset]:
        """SIMULATION : approuve toutes les entrées incluses à la place de l'opérateur."""
        return [
            Asset(
                id=f"asset-scope-{number}",
                address=entry.value,
                scope_entry=entry,
                approved_by_operator=True,
            )
            for number, entry in enumerate(scope.included, start=1)
        ]


class Planner:
    """Compte les tours et choisit la prochaine étape."""

    def plan(self, state: ChainSightState) -> StateUpdate:
        """Démarre un nouveau tour."""
        return {"turn": state.turn + 1}

    def route(self, state: ChainSightState) -> Literal["recon", "report"]:
        """Continue l'exploration s'il reste un Goal à prouver et du budget."""
        # `turn` vient d'être incrémenté : le tour n°max_turns est donc encore permis.
        has_budget = state.turn <= state.max_turns
        if state.has_unproven_goal() and has_budget:
            return "recon"
        return "report"


class ReconWorker:
    """Explore la cible (stub)."""

    def explore(self, state: ChainSightState) -> StateUpdate:
        """Renvoie un Fact factice, ou un blocage si la cible est hors périmètre."""
        # Le contrôle a lieu avant toute action. Sans mission, le scope vide refuse tout.
        scope = state.mission.scope if state.mission else Scope()
        if not ScopeGate(scope, state.assets).is_allowed(state.target):
            blocked = BlockedAction(
                id=f"blocked-recon-{state.turn}",
                target=state.target,
                reason="Cible hors du périmètre approuvé",
            )
            return {"blocked_actions": [blocked]}

        fact = Fact(
            id=f"fact-recon-{state.turn}",
            statement=f"Observation factice de {state.target} au tour {state.turn}",
            source=FactSource.TOOL_OUTPUT,
            confidence=0.5,
        )
        return {"facts": [fact]}


class Reporter:
    """Rédige le rapport final."""

    def write_report(self, state: ChainSightState) -> StateUpdate:
        """Résume l'état final sous forme de texte."""
        mission_name = state.mission.name if state.mission else "aucune"
        proven_count = sum(goal.is_proven(state.traffic) for goal in state.goals)
        lines = [
            f"Mission  : {mission_name}",
            f"Cible    : {state.target}",
            f"Goals    : {proven_count} prouvé(s) sur {len(state.goals)}",
            f"Facts    : {len(state.facts)}",
            f"Findings : {len(state.findings)}",
            f"Blocages : {len(state.blocked_actions)}",
        ]
        return {"report": "\n".join(lines)}


def build_graph() -> CompiledStateGraph:
    """Instancie les agents, les relie et compile le graphe."""
    planner = Planner()
    graph = StateGraph(ChainSightState)

    graph.add_node("orchestrator", Orchestrator().start_mission)
    graph.add_node("planner", planner.plan)
    graph.add_node("recon", ReconWorker().explore)
    graph.add_node("report", Reporter().write_report)

    graph.add_edge(START, "orchestrator")
    graph.add_edge("orchestrator", "planner")
    graph.add_conditional_edges("planner", planner.route)
    graph.add_edge("recon", "planner")
    graph.add_edge("report", END)

    # L'état est conservé en mémoire vive, par `thread_id`.
    return graph.compile(checkpointer=MemorySaver())
