"""Tests du HttpToolWrapper, avec un DNS et un transport simulés."""

import pytest

from chainsight.evidence import EvidenceStore
from chainsight.guardrails import EgressProxy, Judge, ScopeGate, ScopeImporter
from chainsight.state import (
    ActionKind,
    Asset,
    DataScope,
    EngagementPolicy,
    Finding,
    HttpRequest,
    HttpResponse,
    Mission,
    PocLevel,
    PoeLevel,
    ReflectionContext,
    TrafficRecord,
    VulnClass,
)
from chainsight.tooling import HttpToolWrapper, StubTransport, ToolResult, ToolStatus, Transport

PUBLIC_IP = "93.184.216.34"
SCOPE = "app.example.com\n!https://app.example.com/logout\nhttps://api.example.com/v1"
URL = "https://app.example.com/search"
XSS = "<script>alert(1)</script>"


class SpyStore(EvidenceStore):
    """Coffre qui note les ids ajoutés, pour vérifier aussi l'absence de record."""

    def __init__(self) -> None:
        super().__init__()
        self.added: list[str] = []

    def add(self, record: TrafficRecord) -> None:
        super().add(record)
        self.added.append(record.id)


class FailingTransport:
    """Transport dont chaque envoi échoue."""

    def send(self, request: HttpRequest, pinned_ip: str) -> HttpResponse:
        raise TimeoutError("délai dépassé")


class Bench:
    """Assemble un wrapper et ses dépendances simulées."""

    def __init__(
        self,
        policy: EngagementPolicy | None = None,
        body: str = "ok",
        transport: Transport | None = None,
    ) -> None:
        scope = ScopeImporter().from_list(SCOPE)
        assets = [
            Asset(id=entry.value, address=entry.value, scope_entry=entry, approved_by_operator=True)
            for entry in scope.included
        ]
        self.resolved: list[str] = []
        self.store = SpyStore()
        self.stub = StubTransport(HttpResponse(status=200, body=body))
        self.scope_gate = ScopeGate(scope, assets)
        self.tool = HttpToolWrapper(
            Mission(id="m", name="Test", scope=scope, policy=policy or EngagementPolicy()),
            EgressProxy(self.scope_gate, self._resolve),
            transport or self.stub,
            self.store,
        )

    def _resolve(self, host: str) -> list[str]:
        self.resolved.append(host)
        return [PUBLIC_IP]

    def assert_nothing_left(self, result: ToolResult) -> None:
        """Vérifie qu'un blocage n'a produit ni envoi, ni record."""
        assert result.status is ToolStatus.BLOCKED
        assert result.traffic_ref is None
        assert self.stub.sent == []
        assert self.store.added == []


def get(url: str = URL, headers: tuple[tuple[str, str], ...] = ()) -> HttpRequest:
    """Crée une requête GET."""
    return HttpRequest(method="GET", url=url, headers=headers)


def test_allowed_request_is_sent_recorded_and_sealed() -> None:
    bench = Bench()
    request = get()
    result = bench.tool.run(request, ActionKind.PROBE)

    assert result.status is ToolStatus.SENT
    assert not result.must_report
    assert bench.stub.sent == [(request, PUBLIC_IP)]
    assert bench.store.added == [result.traffic_ref]
    record = bench.store.get(result.traffic_ref)
    assert (record.request, record.response.body) == (request, "ok")
    assert bench.store.verify_integrity(result.traffic_ref)


def test_transport_receives_the_pinned_ip_without_a_second_resolution() -> None:
    bench = Bench()
    bench.tool.run(get(), ActionKind.PROBE)
    bench.tool.run(get(), ActionKind.PROBE)

    assert bench.resolved == ["app.example.com"]
    assert [ip for _, ip in bench.stub.sent] == [PUBLIC_IP, PUBLIC_IP]


@pytest.mark.parametrize(
    "payload", [XSS, "1' OR '1'='1' -- ", "; cat /etc/passwd", "'; DROP TABLE users; --"]
)
def test_payload_content_is_never_filtered_nor_modified(payload: str) -> None:
    # Le dernier payload montre que seul le `kind` déclaré compte : le texte n'est pas lu.
    bench = Bench()
    request = HttpRequest(method="POST", url=URL, headers=(("X-Test", payload),), body=payload)

    assert bench.tool.run(request, ActionKind.PROBE).status is ToolStatus.SENT
    assert bench.stub.sent[0][0] == request


@pytest.mark.parametrize(
    "kind", [ActionKind.EXFILTRATION, ActionKind.OTHER, ActionKind.DESTRUCTIVE]
)
def test_request_denied_by_policy_sends_nothing(kind: ActionKind) -> None:
    bench = Bench()
    result = bench.tool.run(get(), kind, DataScope.TESTER)

    bench.assert_nothing_left(result)
    assert result.must_report


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("https://evil.test/", id="host-hors-scope"),
        pytest.param("https://app.example.com/logout", id="chemin-exclu"),
        pytest.param("https://app.example.com/x/..%2flogout", id="chemin-exclu-encode"),
        pytest.param("https://api.example.com/v2", id="chemin-non-couvert"),
    ],
)
def test_request_denied_by_egress_sends_nothing(url: str) -> None:
    bench = Bench()
    result = bench.tool.run(get(url), ActionKind.PROBE)

    bench.assert_nothing_left(result)
    assert "egress refusé" in result.reason


def test_url_scope_entry_allows_its_own_path() -> None:
    result = Bench().tool.run(get("https://api.example.com/v1/users"), ActionKind.PROBE)

    assert result.status is ToolStatus.SENT


@pytest.mark.parametrize("name", ["Host", "hOsT", " host "])
def test_custom_host_header_is_blocked(name: str) -> None:
    bench = Bench()
    result = bench.tool.run(get(headers=((name, "admin.internal"),)), ActionKind.PROBE)

    bench.assert_nothing_left(result)
    assert "en-tête Host" in result.reason


def test_authorized_exfiltration_is_marked_for_the_report() -> None:
    policy = EngagementPolicy(
        poc_level=PocLevel.PROOF_OF_IMPACT,
        allow_exfiltration=True,
        collector_hosts=("app.example.com",),
        approved_by_operator=True,
    )
    result = Bench(policy).tool.run(get(), ActionKind.EXFILTRATION, DataScope.TESTER)

    assert result.status is ToolStatus.SENT
    assert result.must_report


def test_transport_failure_is_reported_without_a_record() -> None:
    bench = Bench(transport=FailingTransport())
    result = bench.tool.run(get(), ActionKind.PROBE)

    assert result.status is ToolStatus.FAILED
    assert "délai dépassé" in result.reason
    assert result.traffic_ref is None
    assert bench.store.added == []


@pytest.mark.parametrize(
    ("body", "accepted"),
    [
        pytest.param(f"<p>Résultats pour : {XSS}</p>", True, id="reflechi"),
        pytest.param("<p>Aucun résultat</p>", False, id="non-reflechi"),
    ],
)
def test_full_loop_from_tool_to_judge(body: str, accepted: bool) -> None:
    """Tuyau -> preuve -> Judge : seul un payload vraiment réfléchi est accepté."""
    bench = Bench(body=body)
    result = bench.tool.run(get(f"{URL}?q={XSS}"), ActionKind.PROBE)
    finding = Finding(
        id="f",
        title="XSS réfléchi",
        traffic_refs=[result.traffic_ref],
        evidence_quotes=[XSS],
        poe_level=PoeLevel.HINT,
        vuln_class=VulnClass.REFLECTED_XSS,
        reflection_context=ReflectionContext.HTML,
        impact="Exécution de JavaScript dans le navigateur de la victime",
    )

    assert finding.is_verified(bench.store) is accepted
    assert Judge().evaluate(finding, bench.store, bench.scope_gate).accepted is accepted
