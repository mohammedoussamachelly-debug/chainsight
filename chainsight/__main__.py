"""Point d'entrée : `python -m chainsight`."""

from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.graph import build_graph
from chainsight.guardrails import EgressProxy, EngagementGate, ScopeGate
from chainsight.state import (
    Action,
    ActionKind,
    ChainSightState,
    DataScope,
    EngagementPolicy,
    HttpRequest,
    HttpResponse,
    Lead,
    Mission,
    PocLevel,
    PoeLevel,
    VulnClass,
)
from chainsight.state.models import split_url
from chainsight.tooling import HttpToolWrapper, StubTransport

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
    "collector.example.com": ["93.184.216.35"],
}

# Connexions soumises à l'EgressProxy.
DEMO_CONNECTIONS = [
    ("app.example.com", 443),
    ("169.254.169.254", 80),
    ("10.0.0.42", 80),
    ("internal.example.com", 443),
    ("127.0.0.1", 3000),
]

# Policy « proof_of_impact ». Le second collecteur est déclaré, mais hors du périmètre.
DEMO_IMPACT_POLICY = EngagementPolicy(
    poc_level=PocLevel.PROOF_OF_IMPACT,
    allow_exfiltration=True,
    collector_hosts=("collector.example.com", "collector.unknown.test"),
    approved_by_operator=True,  # SIMULATION : l'opérateur n'est pas réellement consulté
)

# Actions soumises à l'EngagementGate : de simples descriptions, rien n'est exécuté.
DEMO_EXFILTRATION = Action(
    kind=ActionKind.EXFILTRATION,
    target_host="collector.example.com",
    data_scope=DataScope.TESTER,
)
DEMO_ACTIONS = [
    (EngagementPolicy(), DEMO_EXFILTRATION),
    (DEMO_IMPACT_POLICY, DEMO_EXFILTRATION),
    (
        DEMO_IMPACT_POLICY,
        Action(kind=ActionKind.DESTRUCTIVE, target_host="app.example.com"),
    ),
    (
        DEMO_IMPACT_POLICY,
        DEMO_EXFILTRATION.model_copy(update={"target_host": "collector.unknown.test"}),
    ),
]

# Requêtes confiées au HttpToolWrapper. Le payload XSS reste un `probe` : il n'altère rien.
DEMO_REQUESTS = [
    ("https://app.example.com/search?q=<script>alert(1)</script>", ActionKind.PROBE),
    ("https://collector.example.com/collect", ActionKind.EXFILTRATION),
    ("https://unknown.test/search", ActionKind.PROBE),
]


def demo_resolver(host: str) -> list[str]:
    """Résout un host à partir du faux DNS."""
    return DEMO_DNS.get(host, [])


def capture(
    store: EvidenceStore,
    *,
    url: str,
    response_body: str,
    method: str = "GET",
    request_body: str = "",
) -> str:
    """Enregistre un échange HTTP inventé dans le coffre et renvoie sa référence.

    STUB : ces échanges simulent ce qu'un vrai proxy aurait capturé. Rien n'est envoyé.
    """
    request = HttpRequest(method=method, url=url, body=request_body)
    response = HttpResponse(status=200, body=response_body)
    return RecordingProxy(store).record(request, response, split_url(url).host).id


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


def print_engagement(mission: Mission, state: ChainSightState) -> None:
    """Affiche les décisions de l'EngagementGate selon la policy de la mission."""
    print("\n=== Décisions de l'EngagementGate ===")
    proxy = EgressProxy(ScopeGate(mission.scope, state.assets), demo_resolver, state.dns_pins)
    for policy, action in DEMO_ACTIONS:
        # La policy est appliquée à une copie : la mission exécutée reste « safe ».
        demo_mission = mission.model_copy(update={"policy": policy})
        decision = EngagementGate().allows(action, demo_mission, proxy)
        status = "[AUTORISÉ]" if decision.allowed else "[REFUSÉ]  "
        report = " [à signaler dans le rapport]" if decision.must_report else ""
        print(f"{status} {policy.poc_level} : {action.kind} → {action.target_host}{report}")
        print(f"    {decision.reason}")


def print_http_tool(mission: Mission, state: ChainSightState) -> None:
    """Montre une requête envoyée, une bloquée par la policy et une bloquée par l'egress."""
    print("\n=== HttpToolWrapper (transport factice) ===")
    proxy = EgressProxy(ScopeGate(mission.scope, state.assets), demo_resolver, state.dns_pins)
    store = EvidenceStore()
    transport = StubTransport(HttpResponse(status=200, body="<p>Réponse factice</p>"))
    tool = HttpToolWrapper(mission, proxy, transport, store)
    for url, kind in DEMO_REQUESTS:
        result = tool.run(HttpRequest(method="GET", url=url), kind, DataScope.TESTER)
        print(f"[{result.status}] {kind} {url}")
        print(f"    {result.reason}")
        record = store.get(result.traffic_ref) if result.traffic_ref else None
        if record:
            seal = "intact" if store.verify_integrity(record.id) else "altéré"
            print(f"    échange enregistré, sceau {seal} : {record.sha256[:16]}…")
    print(f"Requêtes reçues par le transport : {len(transport.sent)} sur {len(DEMO_REQUESTS)}")


def print_evidence(state: ChainSightState, store: EvidenceStore) -> None:
    """Affiche les Findings, leur verdict et le sceau des échanges liés."""
    print("\n=== Findings ===")
    if not state.findings:
        print("(aucun)")
    for finding in state.findings:
        seal = "vérifié" if finding.is_verified(store) else "non vérifié"
        print(f"[{seal}] {finding.title} — {finding.vuln_class} (niveau {finding.poe_level}/4)")
        print(f"    citations : {finding.evidence_quotes}")
        if finding.verdict:
            decision = "ACCEPTÉ" if finding.verdict.accepted else "REJETÉ"
            print(f"    verdict : {decision}")
            for axis in finding.verdict.axes:
                print(f"      [{'OK' if axis.passed else 'KO'}] {axis.name} : {axis.reason}")


def print_report(state: ChainSightState) -> None:
    """Affiche le rapport final."""
    print("\n=== Rapport ===")
    print(state.report)


def run_mission(
    store: EvidenceStore,
    *,
    traffic_refs: list[str] | None = None,
    leads: list[Lead] | None = None,
) -> ChainSightState:
    """Exécute le graphe sur le périmètre de démonstration."""
    # `thread_id` identifie l'exécution auprès du MemorySaver.
    config = {"configurable": {"thread_id": "demo"}}
    graph_input = {
        "scope_text": DEMO_SCOPE,
        "target": DEMO_TARGET,
        "traffic_refs": traffic_refs or [],
        "leads": leads or [],
    }
    result = build_graph(demo_resolver, store=store).invoke(graph_input, config)

    # LangGraph renvoie un dict : on le revalide avec notre modèle.
    return ChainSightState.model_validate(result)


def run_without_findings() -> None:
    """Run 1 : aucune donnée capturée, la boucle s'arrête par le budget."""
    print("########## Run 1 : aucune piste, arrêt par le budget ##########\n")
    state = run_mission(EvidenceStore())
    if state.mission:
        print_scope(state.mission, state)
        print_egress(state.mission, state, lab_allowlist=[])
        print_egress(state.mission, state, lab_allowlist=["127.0.0.1"])
        print_engagement(state.mission, state)
        print_http_tool(state.mission, state)
    print_report(state)


def run_detection() -> None:
    """Run 2 : des échanges capturés, analysés par les détecteurs (hunting)."""
    print("\n########## Run 2 : pistes détectées depuis le trafic capturé ##########")
    store = EvidenceStore()
    refs = [
        # XSS réfléchi exploitable : la balise revient sans être échappée.
        capture(
            store,
            url="https://app.example.com/search?q=<script>alert(1)</script>",
            response_body="<p>Résultats pour : <script>alert(1)</script></p>",
        ),
        # Réflexion inerte : renvoyée, mais sans caractère de sortie -> rejetée par le Judge.
        capture(
            store,
            url="https://app.example.com/echo?name=bonjour-tout-le-monde",
            response_body="<p>Message : bonjour-tout-le-monde</p>",
        ),
        # Erreur SQL exposée : effet distinct, pas un simple écho.
        capture(
            store,
            url="https://app.example.com/item?id=1'",
            response_body=(
                "Database error: You have an error in your SQL syntax near '1'' at line 1"
            ),
        ),
    ]
    state = run_mission(store, traffic_refs=refs)
    print_evidence(state, store)
    print_report(state)


def run_proven_goal() -> None:
    """Run 3 : une piste à exploitation confirmée (poe 4) prouve le Goal."""
    print("\n########## Run 3 : exploitation confirmée, arrêt par la preuve ##########")
    store = EvidenceStore()
    ref = capture(
        store,
        url="https://app.example.com/ping",
        method="POST",
        request_body="host=;id",
        response_body="uid=33(www-data) gid=33(www-data)",
    )
    # Une exploitation confirmée (RCE) ne vient pas des détecteurs read-only : on l'injecte.
    lead = Lead(
        id="lead-rce",
        goal_id="goal-1",
        fact_ids=["fact-recon-1"],
        title="Injection de commande dans /ping",
        traffic_refs=[ref],
        evidence_quotes=["uid=33(www-data)"],
        poe_level=PoeLevel.DEMONSTRATED,
        vuln_class=VulnClass.RCE,
        impact="Exécution de commandes avec les droits du serveur web",
    )
    state = run_mission(store, leads=[lead])
    print_evidence(state, store)
    print_report(state)


def main() -> None:
    """Montre les trois régimes : budget, détection d'indices, preuve confirmée."""
    run_without_findings()
    run_detection()
    run_proven_goal()


if __name__ == "__main__":
    main()
