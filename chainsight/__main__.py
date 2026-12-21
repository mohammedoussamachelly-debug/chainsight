"""Point d'entrée : `python -m chainsight`."""

from chainsight.graph import build_graph
from chainsight.guardrails import ScopeGate
from chainsight.state import ChainSightState, Mission

# Domaines réservés à la documentation (RFC 2606). Le squelette ne les contacte jamais.
DEMO_SCOPE = """
# Périmètre d'exemple
example.com
*.example.com:443
10.0.0.0/24
!admin.example.com
"""
DEMO_TARGET = "https://app.example.com"

# Cibles soumises au ScopeGate pour illustrer ses décisions.
DEMO_CHECKS = [
    "https://app.example.com/login",
    "10.0.0.42",
    "https://admin.example.com",
    "https://unknown.test",
]


def print_scope(mission: Mission, state: ChainSightState) -> None:
    """Affiche les règles du scope, leurs avertissements et quelques décisions."""
    approved = [asset.scope_entry for asset in state.assets if asset.approved_by_operator]

    print("=== Scope ===")
    for entry in mission.scope.entries:
        if not entry.included:
            status = "exclu"
        elif entry in approved:
            status = "approuvé"
        else:
            status = "non approuvé"
        print(f"[{status}] {entry.kind} : {entry.value}")
        if entry.warning:
            print(f"    /!\\ {entry.warning}")

    print("\n=== Décisions du ScopeGate ===")
    gate = ScopeGate(mission.scope, state.assets)
    for target in DEMO_CHECKS:
        decision = "[AUTORISÉ]" if gate.is_allowed(target) else "[REFUSÉ]  "
        print(f"{decision} {target}")


def print_state(state: ChainSightState) -> None:
    """Affiche le rapport, puis le détail de l'état final."""
    print("\n=== Rapport ===")
    print(state.report)
    print("\n=== État final ===")
    print(state.model_dump_json(indent=2, exclude={"report", "scope_text"}))


def main() -> None:
    """Exécute le graphe sur le périmètre de démonstration."""
    # `thread_id` identifie l'exécution auprès du MemorySaver.
    config = {"configurable": {"thread_id": "demo"}}
    graph_input = {"scope_text": DEMO_SCOPE, "target": DEMO_TARGET}
    result = build_graph().invoke(graph_input, config)

    # LangGraph renvoie un dict : on le revalide avec notre modèle.
    state = ChainSightState.model_validate(result)
    if state.mission:
        print_scope(state.mission, state)
    print_state(state)


if __name__ == "__main__":
    main()
