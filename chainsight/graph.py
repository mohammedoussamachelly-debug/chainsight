"""Graphe LangGraph du squelette.

    START -> orchestrator -> planner -> report -> END
                              ^   |
                              |   v
            evidence <- hunting <- recon

Chaque nœud est une méthode d'un objet. Elle lit l'état et renvoie seulement
les champs à modifier. Tous les nœuds sont des stubs : ni réseau, ni outil réel.
"""

from collections.abc import Sequence
from typing import Any, Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from chainsight.detectors import DetectionContext, DetectorRegistry, default_registry
from chainsight.evidence import EvidenceStore
from chainsight.guardrails import EgressProxy, Judge, Resolver, ScopeGate, ScopeImporter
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

# Mise à jour partielle de l'état, renvoyée par un nœud.
StateUpdate = dict[str, Any]


def build_scope_gate(state: ChainSightState) -> ScopeGate:
    """Crée le ScopeGate de la mission. Sans mission, le scope vide refuse tout."""
    scope = state.mission.scope if state.mission else Scope()
    return ScopeGate(scope, state.assets)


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
        """Reçoit le coffre, dont le Judge a besoin pour évaluer les preuves."""
        self._store = store
        self._judge = Judge()

    def plan(self, state: ChainSightState) -> StateUpdate:
        """Démarre un nouveau tour."""
        return {"turn": state.turn + 1}

    def route(self, state: ChainSightState) -> Literal["recon", "report"]:
        """Continue l'exploration s'il reste un Goal à prouver et du budget."""
        # `turn` vient d'être incrémenté : le tour n°max_turns est donc encore permis.
        has_budget = state.turn <= state.max_turns
        scope_gate = build_scope_gate(state)
        # Le Judge réévalue chaque preuve : un verdict enregistré ne suffit pas.
        has_unproven_goal = any(
            not self._judge.is_goal_proven(goal, self._store, scope_gate) for goal in state.goals
        )
        if has_unproven_goal and has_budget:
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
        # Le contrôle a lieu avant toute action.
        scope_gate = build_scope_gate(state)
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


class HuntingWorker:
    """Fait analyser par les détecteurs enfichables les échanges déjà capturés."""

    def __init__(self, store: EvidenceStore, registry: DetectorRegistry | None = None) -> None:
        """Reçoit le coffre (pour lire les échanges) et le registre de détecteurs."""
        self._store = store
        self._registry = registry or default_registry()

    def hunt(self, state: ChainSightState) -> StateUpdate:
        """Construit un contexte par Asset approuvé, puis agrège les pistes trouvées."""
        if not state.goals:
            return {}
        goal_id = state.goals[0].id
        records = [record for ref in state.traffic_refs if (record := self._store.get(ref))]
        facts = tuple(state.facts)

        leads: list[Lead] = []
        for asset in state.assets:
            if not asset.approved_by_operator or asset.scope_entry is None:
                continue
            # Un ScopeGate limité à cet Asset : le détecteur ne voit que SON trafic in-scope.
            asset_gate = ScopeGate(Scope(entries=[asset.scope_entry]), [asset])
            asset_traffic = tuple(r for r in records if asset_gate.is_allowed(r.request.url))
            if not asset_traffic:
                continue
            context = DetectionContext(
                asset=asset, goal_id=goal_id, facts=facts, traffic=asset_traffic
            )
            leads.extend(self._registry.dispatch(context))
        return {"leads": leads}


class EvidenceWorker:
    """Transforme les pistes en Findings appuyés sur le coffre (stub)."""

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre et prépare l'enregistrement des échanges."""
        self._store = store
        self._judge = Judge()

    def collect(self, state: ChainSightState) -> StateUpdate:
        """Crée un Finding par nouvelle piste, et l'attache à son Goal si le Judge l'accepte."""
        scope_gate = build_scope_gate(state)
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
            verdict = self._judge.evaluate(finding, self._store, scope_gate)
            finding = finding.model_copy(update={"verdict": verdict})
            findings.append(finding)

            # Un Finding rejeté est conservé avec ses raisons, mais ne prouve rien.
            goal = goals.get(lead.goal_id)
            if goal is None or goal.proof is not None or not verdict.accepted:
                continue
            # On n'attache le Finding que s'il prouve VRAIMENT le Goal (exploitation
            # confirmée + accepté) : un simple indice est gardé sans devenir une preuve.
            candidate = goal.model_copy(update={"proof": finding})
            if self._judge.is_goal_proven(candidate, self._store, scope_gate):
                goals[goal.id] = candidate

        return {"findings": findings, "goals": list(goals.values())}

    def _build_finding(self, finding_id: str, lead: Lead) -> Finding:
        """Crée le Finding qui référence les échanges déjà capturés de la piste."""
        return Finding(
            id=finding_id,
            title=lead.title,
            traffic_refs=lead.traffic_refs,
            evidence_quotes=lead.evidence_quotes,
            poe_level=lead.poe_level,
            vuln_class=lead.vuln_class,
            impact=lead.impact,
            reflection_context=lead.reflection_context,
            evidence_mode=lead.evidence_mode,
        )


class Reporter:
    """Rédige le rapport final."""

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre, dont le Judge a besoin pour évaluer les preuves."""
        self._store = store
        self._judge = Judge()

    def write_report(self, state: ChainSightState) -> StateUpdate:
        """Résume l'état final sous forme de texte."""
        mission_name = state.mission.name if state.mission else "aucune"
        scope_gate = build_scope_gate(state)
        proven_count = sum(
            self._judge.is_goal_proven(goal, self._store, scope_gate) for goal in state.goals
        )
        # Les verdicts sont recalculés, comme pour les Goals.
        verdict_lines = [
            f"- {finding.title} : {self._judge.evaluate(finding, self._store, scope_gate).reason}"
            for finding in state.findings
        ]
        stop_reason = "preuve obtenue" if proven_count == len(state.goals) else "budget épuisé"
        lines = [
            f"Mission  : {mission_name}",
            f"Cible    : {state.target}",
            f"Arrêt    : {stop_reason}",
            f"Goals    : {proven_count} prouvé(s) sur {len(state.goals)}",
            f"Facts    : {len(state.facts)}",
            f"Findings : {len(state.findings)}",
            f"Blocages : {len(state.blocked_actions)}",
        ]
        lines += verdict_lines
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
    graph.add_node("hunting", HuntingWorker(store).hunt)
    graph.add_node("evidence", EvidenceWorker(store).collect)
    graph.add_node("report", Reporter(store).write_report)

    graph.add_edge(START, "orchestrator")
    graph.add_edge("orchestrator", "planner")
    graph.add_conditional_edges("planner", planner.route)
    graph.add_edge("recon", "hunting")
    graph.add_edge("hunting", "evidence")
    graph.add_edge("evidence", "planner")
    graph.add_edge("report", END)

    # L'état est conservé en mémoire vive, par `thread_id`.
    return graph.compile(checkpointer=MemorySaver())
