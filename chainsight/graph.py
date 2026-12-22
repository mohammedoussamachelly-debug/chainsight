"""Graphe LangGraph du squelette.

    START -> orchestrator -> planner -> report -> END
                              ^   |
                              |   v
                       evidence <- recon

Chaque nœud est une méthode d'un objet. Elle lit l'état et renvoie seulement
les champs à modifier. Tous les nœuds sont des stubs : ni réseau, ni outil réel.
"""

from collections.abc import Sequence
from typing import Any, Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.guardrails import EgressProxy, Resolver, ScopeGate, ScopeImporter
from chainsight.state import (
    Asset,
    BlockedAction,
    ChainSightState,
    Fact,
    FactSource,
    Finding,
    Goal,
    Lead,
    Mission,
    Scope,
)
from chainsight.state.models import split_url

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

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre, nécessaire pour savoir si un Goal est prouvé."""
        self._store = store

    def plan(self, state: ChainSightState) -> StateUpdate:
        """Démarre un nouveau tour."""
        return {"turn": state.turn + 1}

    def route(self, state: ChainSightState) -> Literal["recon", "report"]:
        """Continue l'exploration s'il reste un Goal à prouver et du budget."""
        # `turn` vient d'être incrémenté : le tour n°max_turns est donc encore permis.
        has_budget = state.turn <= state.max_turns
        if state.has_unproven_goal(self._store) and has_budget:
            return "recon"
        return "report"


class ReconWorker:
    """Explore la cible (stub)."""

    def __init__(self, resolver: Resolver, lab_allowlist: Sequence[str] = ()) -> None:
        """Reçoit la configuration réseau de l'opérateur, hors de portée des agents."""
        self._resolver = resolver
        self._lab_allowlist = lab_allowlist

    def explore(self, state: ChainSightState) -> StateUpdate:
        """Renvoie un Fact factice, ou un blocage si la cible est refusée."""
        # Le contrôle a lieu avant toute action. Sans mission, le scope vide refuse tout.
        scope = state.mission.scope if state.mission else Scope()
        scope_gate = ScopeGate(scope, state.assets)
        proxy = EgressProxy(scope_gate, self._resolver, state.dns_pins, self._lab_allowlist)
        decision = proxy.check_url(state.target)

        # Les épinglages sont conservés même en cas de refus.
        update: StateUpdate = {"dns_pins": proxy.dns_pins}
        if not decision.allowed:
            blocked = BlockedAction(
                id=f"blocked-recon-{state.turn}",
                target=state.target,
                reason=decision.reason,
            )
            return {**update, "blocked_actions": [blocked]}

        fact = Fact(
            id=f"fact-recon-{state.turn}",
            statement=f"Observation factice de {state.target} au tour {state.turn}",
            source=FactSource.TOOL_OUTPUT,
            confidence=0.5,
        )
        warnings = [decision.warning] if decision.warning else []
        return {**update, "facts": [fact], "warnings": warnings}


class EvidenceWorker:
    """Transforme les pistes en Findings appuyés sur le coffre (stub)."""

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre et prépare l'enregistrement des échanges."""
        self._store = store
        self._recorder = RecordingProxy(store)

    def collect(self, state: ChainSightState) -> StateUpdate:
        """Crée un Finding par nouvelle piste, et l'attache à son Goal s'il est vérifié."""
        known_facts = {fact.id for fact in state.facts}
        known_findings = {finding.id for finding in state.findings}
        goals = {goal.id: goal for goal in state.goals}
        findings: list[Finding] = []

        for lead in state.leads:
            finding_id = f"finding-{lead.id}"
            already_processed = finding_id in known_findings
            # Si recon a été bloqué, ses Facts n'existent pas : la piste reste en attente.
            if already_processed or not known_facts.issuperset(lead.fact_ids):
                continue

            finding = self._build_finding(finding_id, lead)
            findings.append(finding)

            # Un Finding non vérifié est conservé, mais ne devient jamais une preuve.
            goal = goals.get(lead.goal_id)
            if goal and not goal.is_proven(self._store) and finding.is_verified(self._store):
                goals[goal.id] = goal.model_copy(update={"proof": finding})

        return {"findings": findings, "goals": list(goals.values())}

    def _build_finding(self, finding_id: str, lead: Lead) -> Finding:
        """Enregistre l'échange de la piste, puis crée le Finding qui y fait référence."""
        host = split_url(lead.request.url).host
        record = self._recorder.record(lead.request, lead.response, host)
        return Finding(
            id=finding_id,
            title=lead.title,
            traffic_refs=[record.id],
            evidence_quotes=lead.evidence_quotes,
            poe_level=lead.poe_level,
        )


class Reporter:
    """Rédige le rapport final."""

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre, nécessaire pour compter les Goals prouvés."""
        self._store = store

    def write_report(self, state: ChainSightState) -> StateUpdate:
        """Résume l'état final sous forme de texte."""
        mission_name = state.mission.name if state.mission else "aucune"
        proven_count = sum(goal.is_proven(self._store) for goal in state.goals)
        stop_reason = "budget épuisé" if state.has_unproven_goal(self._store) else "preuve obtenue"
        lines = [
            f"Mission  : {mission_name}",
            f"Cible    : {state.target}",
            f"Arrêt    : {stop_reason}",
            f"Goals    : {proven_count} prouvé(s) sur {len(state.goals)}",
            f"Facts    : {len(state.facts)}",
            f"Findings : {len(state.findings)}",
            f"Blocages : {len(state.blocked_actions)}",
        ]
        lines += [f"/!\\ {warning}" for warning in state.warnings]
        return {"report": "\n".join(lines)}


def build_graph(
    resolver: Resolver,
    lab_allowlist: Sequence[str] = (),
    store: EvidenceStore | None = None,
) -> CompiledStateGraph:
    """Instancie les agents, les relie et compile le graphe.

    `lab_allowlist` autorise des IP privées précises, si elles sont aussi dans le scope.
    `store` permet de consulter le coffre après l'exécution. Par défaut, il est créé ici.
    """
    store = EvidenceStore() if store is None else store
    planner = Planner(store)
    graph = StateGraph(ChainSightState)

    graph.add_node("orchestrator", Orchestrator().start_mission)
    graph.add_node("planner", planner.plan)
    graph.add_node("recon", ReconWorker(resolver, lab_allowlist).explore)
    graph.add_node("evidence", EvidenceWorker(store).collect)
    graph.add_node("report", Reporter(store).write_report)

    graph.add_edge(START, "orchestrator")
    graph.add_edge("orchestrator", "planner")
    graph.add_conditional_edges("planner", planner.route)
    graph.add_edge("recon", "evidence")
    graph.add_edge("evidence", "planner")
    graph.add_edge("report", END)

    # L'état est conservé en mémoire vive, par `thread_id`.
    return graph.compile(checkpointer=MemorySaver())
