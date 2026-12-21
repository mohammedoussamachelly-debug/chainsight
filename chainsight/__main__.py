"""Point d'entrée : `python -m chainsight`."""

from chainsight.graph import build_graph
from chainsight.state import ChainSightState

# Domaine réservé à la documentation (RFC 2606). Le squelette ne le contacte jamais.
DEMO_SCOPE = ["https://app.example.com"]


def print_state(state: ChainSightState) -> None:
    """Affiche le rapport, puis le détail de l'état final."""
    print("=== Rapport ===")
    print(state.report)
    print("\n=== État final ===")
    print(state.model_dump_json(indent=2, exclude={"report"}))


def main() -> None:
    """Exécute le graphe sur le périmètre de démonstration."""
    # `thread_id` identifie l'exécution auprès du MemorySaver.
    config = {"configurable": {"thread_id": "demo"}}
    result = build_graph().invoke({"scope": DEMO_SCOPE}, config)

    # LangGraph renvoie un dict : on le revalide avec notre modèle.
    print_state(ChainSightState.model_validate(result))


if __name__ == "__main__":
    main()
