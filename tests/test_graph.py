"""Tests de bout en bout du graphe."""

from collections.abc import Callable

import pytest
from langgraph.graph.state import CompiledStateGraph

from chainsight.__main__ import main
from chainsight.evidence import EvidenceStore, RecordingProxy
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
    VulnClass,
)
from chainsight.state.models import split_url

CONFIG = {"configurable": {"thread_id": "test"}}
INPUT = {"scope_text": "app.example.com", "target": "https://app.example.com"}
PUBLIC_IP = "93.184.216.34"

# Nœuds traversés à chaque tour d'exploration.
ROUND = ["planner", "recon", "hunting", "evidence"]


def fake_resolver(host: str) -> list[str]:
    """Résout tous les hosts vers la même IP publique, sans réseau."""
    return [PUBLIC_IP]


def seed(
    store: EvidenceStore,
    *,
    url: str = "https://app.example.com/ping",
    method: str = "POST",
    request_body: str = "cmd=id",
    response_body: str = "uid=33(www-data)",
) -> str:
    """Enregistre un échange dans le coffre et renvoie sa référence."""
    request = HttpRequest(method=method, url=url, body=request_body)
    response = HttpResponse(status=200, body=response_body)
    return RecordingProxy(store).record(request, response, split_url(url).host).id


def make_lead(ref: str, quote: str, *, poe: PoeLevel = PoeLevel.DEMONSTRATED) -> Lead:
    """Crée une piste RCE référençant un échange déjà capturé."""
    return Lead(
        id="lead-1",
        goal_id="goal-1",
        fact_ids=["fact-recon-1"],
        title="RCE",
        traffic_refs=[ref],
        evidence_quotes=[quote],
        poe_level=poe,
        vuln_class=VulnClass.RCE,
        impact="Exécution de commandes",
    )


@pytest.fixture
def graph() -> CompiledStateGraph:
    """Fournit un graphe neuf, avec une mémoire et un coffre vides."""
    return build_graph(fake_resolver)


def visited_nodes(graph: CompiledStateGraph, graph_input: dict | None) -> list[str]:
    """Exécute le graphe et renvoie les nœuds traversés, dans l'ordre."""
    steps = graph.stream(graph_input, CONFIG, stream_mode="updates")
    return [node for step in steps for node in step]


def saved_state(graph: CompiledStateGraph) -> ChainSightState:
    """Relit l'état final depuis le MemorySaver."""
    return ChainSightState.model_validate(graph.get_state(CONFIG).values)


def run_with_lead(store: EvidenceStore, lead: Lead) -> ChainSightState:
    """Exécute une mission avec une seule piste injectée."""
    graph = build_graph(fake_resolver, store=store)
    visited_nodes(graph, {**INPUT, "leads": [lead]})
    return saved_state(graph)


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
    assert state.findings == []  # pas de trafic capturé -> aucune détection
    assert state.goals[0].proof is None
    assert state.report is not None
    assert "0 prouvé(s) sur 1" in state.report
    assert "budget épuisé" in state.report


def test_confirmed_finding_proves_the_goal_and_stops_the_loop() -> None:
    store = EvidenceStore()
    ref = seed(store)
    graph = build_graph(fake_resolver, store=store)
    nodes = visited_nodes(graph, {**INPUT, "leads": [make_lead(ref, "uid=33(www-data)")]})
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


def test_an_accepted_hint_does_not_prove_the_goal() -> None:
    # Même accepté par le Judge, un indice (poe 1) ne prouve pas le Goal.
    store = EvidenceStore()
    ref = seed(store, response_body="uid=33(www-data)")
    state = run_with_lead(store, make_lead(ref, "uid=33(www-data)", poe=PoeLevel.HINT))
    [finding] = state.findings

    assert finding.verdict is not None
    assert finding.verdict.accepted  # impact décrit + poe >= 1
    assert state.goals[0].proof is None  # mais poe < 3
    assert "budget épuisé" in (state.report or "")


@pytest.mark.parametrize("quote", ["uid=0(root)", "cmd=id"])  # absente, puis dans la requête
def test_unverified_finding_is_kept_but_proves_nothing(quote: str) -> None:
    store = EvidenceStore()
    ref = seed(store)
    graph = build_graph(fake_resolver, store=store)
    nodes = visited_nodes(graph, {**INPUT, "leads": [make_lead(ref, quote)]})
    state = saved_state(graph)

    assert nodes == ["orchestrator", *ROUND * 3, "planner", "report"]
    assert len(state.findings) == 1  # la piste n'est traitée qu'une fois
    assert state.goals[0].proof is None


def _real_case() -> tuple[EvidenceStore, Lead, bool]:
    """Effet réel : la sortie de `id` n'est pas dans la requête."""
    store = EvidenceStore()
    ref = seed(store, request_body="host=;id", response_body="uid=33(www-data) gid=33(www-data)")
    return store, make_lead(ref, "uid=33(www-data)"), True


def _echo_case() -> tuple[EvidenceStore, Lead, bool]:
    """Écho pur : la réponse ne fait que renvoyer le payload de la requête."""
    store = EvidenceStore()
    ref = seed(
        store,
        method="GET",
        url="https://app.example.com/s?q=;id",
        request_body="",
        response_body="<p>Résultats : ;id</p>",
    )
    return store, make_lead(ref, ";id"), False


def _xss_case() -> tuple[EvidenceStore, Lead, bool]:
    """XSS réfléchi : l'écho EST la vulnérabilité, la balise revient non échappée."""
    store = EvidenceStore()
    ref = seed(
        store,
        method="GET",
        url="https://app.example.com/s?q=<script>alert(1)</script>",
        request_body="",
        response_body="<p><script>alert(1)</script></p>",
    )
    lead = Lead(
        id="lead-xss",
        goal_id="goal-1",
        fact_ids=["fact-recon-1"],
        title="XSS réfléchi",
        traffic_refs=[ref],
        evidence_quotes=["<script>alert(1)</script>"],
        poe_level=PoeLevel.CONFIRMED,
        vuln_class=VulnClass.REFLECTED_XSS,
        impact="Exécution de JavaScript dans le navigateur de la victime",
        reflection_context="html",
    )
    return store, lead, True


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(_real_case, id="effet-reel"),
        pytest.param(_echo_case, id="echo-pur"),
        pytest.param(_xss_case, id="xss-reflechi"),
    ],
)
def test_only_findings_accepted_by_the_judge_prove_the_goal(
    case: Callable[[], tuple[EvidenceStore, Lead, bool]],
) -> None:
    store, lead, accepted = case()
    state = run_with_lead(store, lead)
    [finding] = state.findings  # conservé même s'il est rejeté

    assert finding.verdict is not None
    assert finding.verdict.accepted is accepted
    assert (state.goals[0].proof is not None) is accepted
    assert (state.turn <= state.max_turns) is accepted  # preuve, ou budget épuisé
    assert state.report is not None
    assert ("rejeté par le Judge" in state.report) is not accepted


def test_hunting_detects_leads_from_captured_traffic() -> None:
    store = EvidenceStore()
    xss = seed(
        store,
        method="GET",
        url="https://app.example.com/s?q=<script>alert(1)</script>",
        request_body="",
        response_body="<p><script>alert(1)</script></p>",
    )
    sqli = seed(
        store,
        method="GET",
        url="https://app.example.com/i?id=1'",
        request_body="",
        response_body="Erreur: You have an error in your SQL syntax près de x",
    )
    graph = build_graph(fake_resolver, store=store)
    nodes = visited_nodes(graph, {**INPUT, "traffic_refs": [xss, sqli]})
    state = saved_state(graph)

    classes = {finding.vuln_class for finding in state.findings}
    assert classes == {VulnClass.REFLECTED_XSS, VulnClass.SQLI}
    # Les détections sont des indices (poe 1) : acceptées, mais ne prouvent pas le Goal.
    assert all(finding.poe_level == PoeLevel.HINT for finding in state.findings)
    assert all(finding.verdict and finding.verdict.accepted for finding in state.findings)
    assert state.goals[0].proof is None
    assert nodes == ["orchestrator", *ROUND * 3, "planner", "report"]


def test_detected_leads_are_stable_across_turns() -> None:
    # Hunting ré-émet les mêmes pistes à chaque tour ; elles ne sont pas dupliquées.
    store = EvidenceStore()
    sqli = seed(
        store,
        method="GET",
        url="https://app.example.com/i?id=1'",
        request_body="",
        response_body="You have an error in your SQL syntax",
    )
    graph = build_graph(fake_resolver, store=store)
    visited_nodes(graph, {**INPUT, "traffic_refs": [sqli]})
    state = saved_state(graph)

    assert len(state.leads) == 1
    assert len(state.findings) == 1


def test_out_of_scope_traffic_is_never_analysed() -> None:
    store = EvidenceStore()
    # L'échange vise un host hors du périmètre approuvé.
    evil = seed(
        store,
        method="GET",
        url="https://evil.com/s?q=<script>alert(1)</script>",
        request_body="",
        response_body="<script>alert(1)</script>",
    )
    graph = build_graph(fake_resolver, store=store)
    visited_nodes(graph, {**INPUT, "traffic_refs": [evil]})
    state = saved_state(graph)

    assert state.leads == []
    assert state.findings == []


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


def test_lead_is_not_processed_when_recon_is_blocked() -> None:
    store = EvidenceStore()
    ref = seed(store)
    graph = build_graph(fake_resolver, store=store)
    graph_input = {
        **INPUT,
        "target": "https://evil.com",
        "leads": [make_lead(ref, "uid=33(www-data)")],
    }
    visited_nodes(graph, graph_input)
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


def test_main_prints_the_three_runs(capsys: pytest.CaptureFixture[str]) -> None:
    main()

    output = capsys.readouterr().out
    assert "=== Rapport ===" in output
    # Les trois régimes sont montrés.
    assert "budget épuisé" in output
    assert "preuve obtenue" in output
    # Run 2 : détections depuis le trafic capturé.
    assert "Réflexion du paramètre q (XSS possible)" in output
    assert "Message d'erreur SQL exposé" in output
    assert "[OK] effect_not_mere_echo : réflexion active (html)" in output
    assert "verdict : REJETÉ" in output  # la réflexion inerte
    assert "verdict : ACCEPTÉ" in output
    # Run 3 : exploitation confirmée.
    assert "[vérifié] Injection de commande" in output
    # Garde-fous (Run 1).
    assert "port 443 ignoré → périmètre élargi à tous les ports" in output
    assert "[AUTORISÉ] https://app.example.com/login" in output
    assert "[REFUSÉ]   https://admin.example.com" in output
    assert "[AUTORISÉ] app.example.com:443" in output
    assert "[REFUSÉ]   169.254.169.254:80" in output
    assert "[REFUSÉ]   127.0.0.1:3000" in output
    assert "[AUTORISÉ] 127.0.0.1:3000" in output
    assert "LAB : IP privée 127.0.0.1" in output
