"""Point d'entrée : `python -m chainsight`."""

from chainsight.evidence import EvidenceStore
from chainsight.graph import build_graph
from chainsight.guardrails import EgressProxy, ScopeGate
from chainsight.state import (
    ChainSightState,
    HttpRequest,
    HttpResponse,
    Lead,
    Mission,
    PoeLevel,
)

# Domaines réservés à la documentation (RFC 2606). Le squelette ne les contacte jamais.
DEMO_SCOPE = """
# Périmètre d'exemple
example.com
*.example.com:443
10.0.0.0/24
127.0.0.1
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

# Faux DNS : aucune requête réelle n'est envoyée.
DEMO_DNS = {
    "app.example.com": ["93.184.216.34"],
    "internal.example.com": ["10.0.0.5"],  # host approuvé, mais IP privée
}

# Connexions soumises à l'EgressProxy.
DEMO_CONNECTIONS = [
    ("app.example.com", 443),
    ("169.254.169.254", 80),
    ("10.0.0.42", 80),
    ("internal.example.com", 443),
    ("127.0.0.1", 3000),
]

# Piste factice : l'échange HTTP est inventé, aucune requête n'est envoyée.
DEMO_LEAD = Lead(
    id="lead-1",
    goal_id="goal-1",
    fact_ids=["fact-recon-1"],
    title="Injection de commande dans /ping",
    request=HttpRequest(method="POST", url="https://app.example.com/ping", body="host=;id"),
    response=HttpResponse(status=200, body="uid=33(www-data) gid=33(www-data)"),
    evidence_quotes=["uid=33(www-data)"],
    poe_level=PoeLevel.EXPLOITED,
)


def demo_resolver(host: str) -> list[str]:
    """Résout un host à partir du faux DNS."""
    return DEMO_DNS.get(host, [])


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


def print_egress(mission: Mission, state: ChainSightState, lab_allowlist: list[str]) -> None:
    """Affiche les décisions de l'EgressProxy, avec ou sans labo local."""
    print(f"\n=== EgressProxy (lab_allowlist : {', '.join(lab_allowlist) or 'vide'}) ===")
    gate = ScopeGate(mission.scope, state.assets)
    proxy = EgressProxy(gate, demo_resolver, state.dns_pins, lab_allowlist)
    for host, port in DEMO_CONNECTIONS:
        decision = proxy.check(host, port)
        status = "[AUTORISÉ]" if decision.allowed else "[REFUSÉ]  "
        print(f"{status} {host}:{port} ({decision.reason})")
        if decision.warning:
            print(f"    /!\\ {decision.warning}")


def print_state(state: ChainSightState) -> None:
    """Affiche le rapport, puis le détail de l'état final."""
    print("\n=== Rapport ===")
    print(state.report)
    print("\n=== État final ===")
    print(state.model_dump_json(indent=2, exclude={"report", "scope_text"}))


def print_evidence(state: ChainSightState, store: EvidenceStore) -> None:
    """Affiche les Findings et le sceau des échanges qui les prouvent."""
    print("\n=== Preuves ===")
    for finding in state.findings:
        status = "vérifié" if finding.is_verified(store) else "non vérifié"
        print(f"[{status}] {finding.title} (niveau {finding.poe_level}/4)")
        print(f"    citations : {finding.evidence_quotes}")
        for ref in finding.traffic_refs:
            seal = "intact" if store.verify_integrity(ref) else "absent ou altéré"
            record = store.get(ref)
            sha256 = record.sha256 if record else "-"
            print(f"    {ref} : sceau {seal}, SHA-256 {sha256}")


def run_mission(store: EvidenceStore, leads: list[Lead]) -> ChainSightState:
    """Exécute le graphe sur le périmètre de démonstration."""
    # `thread_id` identifie l'exécution auprès du MemorySaver.
    config = {"configurable": {"thread_id": "demo"}}
    graph_input = {"scope_text": DEMO_SCOPE, "target": DEMO_TARGET, "leads": leads}
    result = build_graph(demo_resolver, store=store).invoke(graph_input, config)

    # LangGraph renvoie un dict : on le revalide avec notre modèle.
    return ChainSightState.model_validate(result)


def main() -> None:
    """Montre les deux fins possibles : par le budget, puis par la preuve."""
    print("########## Run 1 : aucune piste, arrêt par le budget ##########\n")
    state = run_mission(EvidenceStore(), leads=[])
    if state.mission:
        print_scope(state.mission, state)
        print_egress(state.mission, state, lab_allowlist=[])
        print_egress(state.mission, state, lab_allowlist=["127.0.0.1"])
    print_state(state)

    print("\n########## Run 2 : une piste vérifiée, arrêt par la preuve ##########")
    store = EvidenceStore()
    state = run_mission(store, leads=[DEMO_LEAD])
    print_evidence(state, store)
    print_state(state)


if __name__ == "__main__":
    main()
