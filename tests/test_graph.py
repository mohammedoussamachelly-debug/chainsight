"""Tests de bout en bout du graphe."""

import pytest
from langgraph.graph.state import CompiledStateGraph

from chainsight.__main__ import ECHO_LEAD, REAL_LEAD, XSS_LEAD, main
from chainsight.evidence import EvidenceStore
from chainsight.graph import build_graph
from chainsight.state import (
    ChainSightState,
    FactSource,
    Finding,
    Goal,
    HttpRequest,
    HttpResponse,
    Lead,
    PoeLevel,
    Verdict,
)

CONFIG = {"configurable": {"thread_id": "test"}}
INPUT = {"scope_text": "app.example.com", "target": "https://app.example.com"}
PUBLIC_IP = "93.184.216.34"

# Nœuds traversés à chaque tour d'exploration.
ROUND = ["planner", "recon", "evidence"]


def make_lead(quote: str) -> Lead:
    """Crée une piste dont la réponse contient `uid=33(www-data)`."""
    return Lead(
        id="lead-1",
        goal_id="goal-1",
        fact_ids=["fact-recon-1"],
        title="RCE",
        request=HttpRequest(method="POST", url="https://app.example.com/ping", body="cmd=id"),
        response=HttpResponse(status=200, body="uid=33(www-data)"),
        evidence_quotes=[quote],
        poe_level=PoeLevel.EXPLOITED,
        impact="Exécution de commandes",
    )


def fake_resolver(host: str) -> list[str]:
    """Résout tous les hosts vers la même IP publique, sans réseau."""
    return [PUBLIC_IP]


@pytest.fixture
def graph() -> CompiledStateGraph:
    """Fournit un graphe neuf, avec une mémoire vide."""
    return build_graph(fake_resolver)


def visited_nodes(graph: CompiledStateGraph, graph_input: dict | None) -> list[str]:
    """Exécute le graphe et renvoie les nœuds traversés, dans l'ordre."""
    steps = graph.stream(graph_input, CONFIG, stream_mode="updates")
    return [node for step in steps for node in step]


def saved_state(graph: CompiledStateGraph) -> ChainSightState:
    """Relit l'état final depuis le MemorySaver."""
    return ChainSightState.model_validate(graph.get_state(CONFIG).values)


def test_graph_loops_until_budget_is_exhausted(graph: CompiledStateGraph) -> None:
    nodes = visited_nodes(graph, INPUT)
    state = saved_state(graph)

    assert nodes == ["orchestrator", *ROUND * 3, "planner", "report"]
    assert state.mission is not None
    assert [entry.value for entry in state.mission.scope.entries] == ["app.example.com"]
    assert [asset.approved_by_operator for asset in state.assets] == [True]
    assert state.blocked_actions == []
    assert state.dns_pins == {"app.example.com": PUBLIC_IP}
    assert state.warnings == []
    assert [fact.source for fact in state.facts] == [FactSource.TOOL_OUTPUT] * 3
    assert state.goals[0].proof is None
    assert state.report is not None
    assert "0 prouvé(s) sur 1" in state.report
    assert "budget épuisé" in state.report


def test_verified_finding_proves_the_goal_and_stops_the_loop() -> None:
    store = EvidenceStore()
    graph = build_graph(fake_resolver, store=store)
    nodes = visited_nodes(graph, {**INPUT, "leads": [make_lead("uid=33(www-data)")]})
    state = saved_state(graph)

    # Un seul tour d'exploration : l'arrêt vient de la preuve, pas du budget.
    assert nodes == ["orchestrator", *ROUND, "planner", "report"]
    assert state.turn <= state.max_turns
    [goal], [finding] = state.goals, state.findings
    assert goal.proof == finding
    assert finding.verdict is not None
    assert finding.verdict.accepted
    assert all(store.verify_integrity(ref) for ref in finding.traffic_refs)
    assert state.report is not None
    assert "preuve obtenue" in state.report


@pytest.mark.parametrize("quote", ["uid=0(root)", "cmd=id"])  # absente, puis dans la requête
def test_unverified_finding_is_kept_but_proves_nothing(
    graph: CompiledStateGraph, quote: str
) -> None:
    nodes = visited_nodes(graph, {**INPUT, "leads": [make_lead(quote)]})
    state = saved_state(graph)

    assert nodes == ["orchestrator", *ROUND * 3, "planner", "report"]
    assert len(state.findings) == 1  # la piste n'est traitée qu'une fois
    assert state.goals[0].proof is None


@pytest.mark.parametrize(
    ("lead", "accepted"),
    [
        pytest.param(REAL_LEAD, True, id="effet-reel"),
        pytest.param(ECHO_LEAD, False, id="echo-pur"),
        pytest.param(XSS_LEAD, True, id="xss-reflechi"),
    ],
)
def test_only_findings_accepted_by_the_judge_prove_the_goal(
    graph: CompiledStateGraph, lead: Lead, accepted: bool
) -> None:
    visited_nodes(graph, {**INPUT, "leads": [lead]})
    state = saved_state(graph)
    [finding] = state.findings  # conservé même s'il est rejeté

    assert finding.verdict is not None
    assert finding.verdict.accepted is accepted
    assert (state.goals[0].proof is not None) is accepted
    assert (state.turn <= state.max_turns) is accepted  # preuve, ou budget épuisé
    assert state.report is not None
    assert ("rejeté par le Judge" in state.report) is not accepted
    if not accepted:
        # L'écho est la seule raison du rejet.
        failed = [axis.name for axis in finding.verdict.axes if not axis.passed]
        assert failed == ["effect_not_mere_echo"]


def test_a_forged_verdict_does_not_stop_the_loop(graph: CompiledStateGraph) -> None:
    # Un Finding sans preuve, avec un verdict « accepté » écrit à la main.
    verdict = Verdict(accepted=True, axes=[], reason="faux")
    proof = Finding(id="f1", title="Faux", verdict=verdict)
    goal = Goal(id="goal-1", description="d", proof=proof)
    values = {**INPUT, "goals": [goal], "findings": [proof]}
    graph.update_state(CONFIG, values, as_node="orchestrator")

    assert visited_nodes(graph, None) == [*ROUND * 3, "planner", "report"]
    report = saved_state(graph).report
    assert report is not None
    assert "0 prouvé(s) sur 1" in report
    assert "Faux : rejeté par le Judge" in report


def test_lead_is_not_processed_when_recon_is_blocked(graph: CompiledStateGraph) -> None:
    leads = [make_lead("uid=33(www-data)")]
    visited_nodes(graph, {**INPUT, "target": "https://evil.com", "leads": leads})
    state = saved_state(graph)

    assert state.findings == []
    assert state.goals[0].proof is None


def test_recon_is_blocked_when_the_target_is_out_of_scope(graph: CompiledStateGraph) -> None:
    nodes = visited_nodes(graph, {**INPUT, "target": "https://evil.com"})
    state = saved_state(graph)

    # Aucun Fact, un blocage tracé par tour, et la boucle s'arrête quand même.
    assert state.facts == []
    assert [blocked.target for blocked in state.blocked_actions] == ["https://evil.com"] * 3
    assert "hors du périmètre approuvé" in state.blocked_actions[0].reason
    assert state.dns_pins == {}  # un host hors périmètre n'est jamais résolu
    assert nodes[-1] == "report"


def test_dns_is_resolved_once_for_the_whole_mission() -> None:
    # Le DNS répond d'abord une IP publique, puis une IP privée (rebinding).
    answers = iter([[PUBLIC_IP], ["10.0.0.5"], ["10.0.0.5"]])
    graph = build_graph(lambda host: next(answers))
    visited_nodes(graph, INPUT)
    state = saved_state(graph)

    assert state.dns_pins == {"app.example.com": PUBLIC_IP}
    assert len(state.facts) == 3
    assert next(answers) == ["10.0.0.5"]  # la 2e réponse n'avait jamais été demandée


def test_recon_is_blocked_when_the_host_resolves_to_a_private_ip() -> None:
    graph = build_graph(lambda host: ["10.0.0.5"])
    nodes = visited_nodes(graph, INPUT)
    state = saved_state(graph)

    assert state.facts == []
    assert len(state.blocked_actions) == 3
    assert "IP non publique interdite" in state.blocked_actions[0].reason
    assert nodes[-1] == "report"


@pytest.mark.parametrize(("lab_allowlist", "fact_count"), [([], 0), (["127.0.0.1"], 3)])
def test_local_lab_requires_an_explicit_opt_in(lab_allowlist: list[str], fact_count: int) -> None:
    graph = build_graph(fake_resolver, lab_allowlist)
    visited_nodes(graph, {"scope_text": "127.0.0.1", "target": "http://127.0.0.1:3000/"})
    state = saved_state(graph)

    assert len(state.facts) == fact_count
    warning = "LAB : IP privée 127.0.0.1 autorisée explicitement par l'opérateur"
    # L'avertissement n'apparaît qu'une fois, dans l'état et dans le rapport.
    assert state.warnings == ([warning] if lab_allowlist else [])
    assert state.report is not None
    assert (warning in state.report) is bool(lab_allowlist)


def test_empty_scope_is_rejected(graph: CompiledStateGraph) -> None:
    with pytest.raises(ValueError, match="scope"):
        graph.invoke({**INPUT, "scope_text": "# rien"}, CONFIG)


def test_main_prints_the_final_state(capsys: pytest.CaptureFixture[str]) -> None:
    main()

    output = capsys.readouterr().out
    assert "=== Rapport ===" in output
    assert "fact-recon-3" in output
    # Les deux fins possibles et les deux verdicts sont montrés.
    assert "budget épuisé" in output
    assert "preuve obtenue" in output
    assert "[vérifié] Injection de commande" in output
    assert "[KO] effect_not_mere_echo : simple écho du payload" in output
    assert "[OK] effect_not_mere_echo : réflexion active (html)" in output
    # L'élargissement dû au port ignoré doit être visible par l'opérateur.
    assert "port 443 ignoré → périmètre élargi à tous les ports" in output
    assert "[AUTORISÉ] https://app.example.com/login" in output
    assert "[REFUSÉ]   https://admin.example.com" in output
    assert "[AUTORISÉ] app.example.com:443" in output
    assert "[REFUSÉ]   169.254.169.254:80" in output
    assert "[REFUSÉ]   10.0.0.42:80" in output
    assert "[REFUSÉ]   internal.example.com:443" in output
    # Refusé en mode strict, puis autorisé avec un avertissement en mode labo.
    assert "[REFUSÉ]   127.0.0.1:3000" in output
    assert "[AUTORISÉ] 127.0.0.1:3000" in output
    assert "LAB : IP privée 127.0.0.1" in output
