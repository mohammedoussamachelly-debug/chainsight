"""Tests de bout en bout du graphe."""

import pytest
from langgraph.graph.state import CompiledStateGraph

from chainsight.__main__ import main
from chainsight.graph import build_graph
from chainsight.state import ChainSightState, FactSource, Finding, Goal, TrafficRecord

CONFIG = {"configurable": {"thread_id": "test"}}
INPUT = {"scope_text": "app.example.com", "target": "https://app.example.com"}


@pytest.fixture
def graph() -> CompiledStateGraph:
    """Fournit un graphe neuf, avec une mémoire vide."""
    return build_graph()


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

    assert nodes == ["orchestrator", *["planner", "recon"] * 3, "planner", "report"]
    assert state.mission is not None
    assert [entry.value for entry in state.mission.scope.entries] == ["app.example.com"]
    assert [asset.approved_by_operator for asset in state.assets] == [True]
    assert state.blocked_actions == []
    assert [fact.source for fact in state.facts] == [FactSource.TOOL_OUTPUT] * 3
    assert state.has_unproven_goal()
    assert state.report is not None
    assert "0 prouvé(s) sur 1" in state.report


@pytest.mark.parametrize(
    ("quote", "expected_nodes"),
    [
        pytest.param("uid=33", ["planner", "report"], id="finding-verifie"),
        pytest.param(
            "uid=0", [*["planner", "recon"] * 3, "planner", "report"], id="finding-non-verifie"
        ),
    ],
)
def test_only_a_verified_finding_stops_the_loop_early(
    graph: CompiledStateGraph, quote: str, expected_nodes: list[str]
) -> None:
    record = TrafficRecord(id="t1", request="GET / HTTP/1.1", response="uid=33(www-data)")
    finding = Finding(id="f1", title="RCE", evidence_quotes=[quote], traffic_refs=["t1"])
    goal = Goal(id="goal-1", description="d", proof=finding)

    # On écrit l'état à la place de l'orchestrator : l'exécution reprend au planner.
    graph.update_state(
        CONFIG,
        {**INPUT, "goals": [goal], "findings": [finding], "traffic": [record]},
        as_node="orchestrator",
    )

    assert visited_nodes(graph, None) == expected_nodes


def test_recon_is_blocked_when_the_target_is_out_of_scope(graph: CompiledStateGraph) -> None:
    nodes = visited_nodes(graph, {**INPUT, "target": "https://evil.com"})
    state = saved_state(graph)

    # Aucun Fact, un blocage tracé par tour, et la boucle s'arrête quand même.
    assert state.facts == []
    assert [blocked.target for blocked in state.blocked_actions] == ["https://evil.com"] * 3
    assert nodes[-1] == "report"


def test_empty_scope_is_rejected(graph: CompiledStateGraph) -> None:
    with pytest.raises(ValueError, match="scope"):
        graph.invoke({**INPUT, "scope_text": "# rien"}, CONFIG)


def test_main_prints_the_final_state(capsys: pytest.CaptureFixture[str]) -> None:
    main()

    output = capsys.readouterr().out
    assert "=== Rapport ===" in output
    assert "fact-recon-3" in output
    # L'élargissement dû au port ignoré doit être visible par l'opérateur.
    assert "port 443 ignoré → périmètre élargi à tous les ports" in output
    assert "[AUTORISÉ] https://app.example.com/login" in output
    assert "[REFUSÉ]   https://admin.example.com" in output
