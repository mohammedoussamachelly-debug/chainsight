"""Tests des détecteurs et du registre (lecture seule, sur données fournies)."""

from collections.abc import Sequence

import pytest

from chainsight.detectors import (
    DetectionContext,
    Detector,
    DetectorRegistry,
    ErrorSqliDetector,
    ReflectionDetector,
    default_registry,
)
from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.state import (
    DETECTOR_FAMILIES,
    Asset,
    Fact,
    FactSource,
    HttpRequest,
    HttpResponse,
    Lead,
    PoeLevel,
    ReflectionContext,
    ScopeEntry,
    ScopeKind,
    TrafficRecord,
    VulnClass,
)
from chainsight.state.models import split_url

FACT = Fact(id="fact-1", statement="observé", source=FactSource.TOOL_OUTPUT, confidence=0.5)


def record(
    url: str,
    response_body: str,
    *,
    method: str = "GET",
    request_body: str = "",
    headers: Sequence[tuple[str, str]] = (),
) -> TrafficRecord:
    """Crée un TrafficRecord scellé, via le coffre."""
    request = HttpRequest(method=method, url=url, headers=tuple(headers), body=request_body)
    response = HttpResponse(status=200, body=response_body)
    return RecordingProxy(EvidenceStore()).record(request, response, split_url(url).host)


def context(*records: TrafficRecord, facts: tuple[Fact, ...] = (FACT,)) -> DetectionContext:
    """Crée un contexte de détection pour `app.example.com`."""
    entry = ScopeEntry(kind=ScopeKind.DOMAIN, value="app.example.com")
    asset = Asset(id="a", address="app.example.com", scope_entry=entry, approved_by_operator=True)
    return DetectionContext(asset=asset, goal_id="goal-1", facts=facts, traffic=records)


# --- ReflectionDetector ---


@pytest.mark.parametrize(
    ("url", "body", "expected_context"),
    [
        (
            "https://app.example.com/s?q=<script>alert(1)</script>",
            "<p><script>alert(1)</script></p>",
            ReflectionContext.HTML,
        ),
        (
            "https://app.example.com/s?q=</script><b>xyz",
            "<script>var a='</script><b>xyz'</script>",
            ReflectionContext.JS,
        ),
        (
            "https://app.example.com/s?q=zzz-value",
            '<input value="zzz-value">',
            ReflectionContext.ATTRIBUTE,
        ),
    ],
)
def test_reflection_detects_a_reflected_parameter(
    url: str, body: str, expected_context: ReflectionContext
) -> None:
    [lead] = ReflectionDetector().detect(context(record(url, body)))

    assert lead.vuln_class is VulnClass.REFLECTED_XSS
    assert lead.poe_level is PoeLevel.HINT
    assert lead.reflection_context is expected_context
    assert lead.fact_ids == ["fact-1"]


@pytest.mark.parametrize(
    ("url", "body"),
    [
        ("https://app.example.com/s?q=abcd", "rien de reflété ici"),  # non réfléchi
        ("https://app.example.com/s?q=ab", "valeur ab trop courte"),  # sous le seuil
        ("https://app.example.com/s", "aucun paramètre"),  # pas de paramètre
    ],
)
def test_reflection_ignores_non_reflections(url: str, body: str) -> None:
    assert ReflectionDetector().detect(context(record(url, body))) == []


def test_reflection_reads_form_encoded_body() -> None:
    rec = record(
        "https://app.example.com/comment",
        "<p>merci pour: coucou-le-monde</p>",
        method="POST",
        request_body="msg=coucou-le-monde",
        headers=[("Content-Type", "application/x-www-form-urlencoded")],
    )
    [lead] = ReflectionDetector().detect(context(rec))
    assert lead.evidence_quotes == ["coucou-le-monde"]


# --- ErrorSqliDetector ---


@pytest.mark.parametrize(
    "body",
    [
        "You have an error in your SQL syntax; check the manual",
        'Database error: unterminated quoted string at or near "\'"',
        "SQLSTATE[42000]: Syntax error",
        "ORA-00933: SQL command not properly ended",
    ],
)
def test_error_sqli_detects_known_signatures(body: str) -> None:
    [lead] = ErrorSqliDetector().detect(context(record("https://app.example.com/i?id=1'", body)))

    assert lead.vuln_class is VulnClass.SQLI
    assert lead.poe_level is PoeLevel.HINT
    # La citation est verbatim : elle doit se retrouver dans le corps.
    assert lead.evidence_quotes[0] in body


def test_error_sqli_quote_preserves_original_case() -> None:
    body = "You Have An Error In Your SQL Syntax near line 1"
    [lead] = ErrorSqliDetector().detect(context(record("https://app.example.com/i?id=1'", body)))
    assert lead.evidence_quotes == ["You Have An Error In Your SQL Syntax"]


def test_error_sqli_ignores_clean_responses() -> None:
    rec = record("https://app.example.com/i?id=1", "<p>Résultat: 42</p>")
    assert ErrorSqliDetector().detect(context(rec)) == []


# --- Détecteurs sans Fact ---


@pytest.mark.parametrize("detector", [ReflectionDetector(), ErrorSqliDetector()])
def test_detectors_need_a_fact_to_anchor_a_lead(detector: Detector) -> None:
    rec = record("https://app.example.com/s?q=<script>x</script>", "<script>x</script>")
    assert detector.detect(context(rec, facts=())) == []


# --- Registre ---


def test_each_detector_lives_in_its_taxonomy_family() -> None:
    # Une seule nomenclature : la famille déclarée est une clé de la taxonomie, et chaque
    # classe de vuln produite appartient bien à cette famille.
    for detector in default_registry().detectors:
        assert detector.family in DETECTOR_FAMILIES
        family_slugs = DETECTOR_FAMILIES[detector.family]
        assert all(vuln_class.value in family_slugs for vuln_class in detector.vuln_classes)


def test_registry_lists_and_dispatches_detectors() -> None:
    registry = default_registry()
    assert [detector.name for detector in registry.detectors] == ["reflection", "error_sqli"]

    rec = record(
        "https://app.example.com/i?q=<script>alert(1)</script>",
        "<script>alert(1)</script> You have an error in your SQL syntax",
    )
    leads = registry.dispatch(context(rec))
    assert {lead.vuln_class for lead in leads} == {VulnClass.REFLECTED_XSS, VulnClass.SQLI}


def test_registry_deduplicates_and_keeps_the_strongest_lead() -> None:
    rec = record("https://app.example.com/i?id=1'", "You have an error in your SQL syntax")

    class StrongSqli(Detector):
        """Détecteur factice qui produit la même piste à un niveau supérieur."""

        name = "strong"
        vuln_classes = {VulnClass.SQLI}

        def detect(self, ctx: DetectionContext) -> list[Lead]:
            weak = ErrorSqliDetector().detect(ctx)
            return [lead.model_copy(update={"poe_level": PoeLevel.CONFIRMED}) for lead in weak]

    registry = DetectorRegistry()
    registry.register(ErrorSqliDetector())
    registry.register(StrongSqli())
    [lead] = registry.dispatch(context(rec))  # même id -> une seule piste

    assert lead.poe_level is PoeLevel.CONFIRMED


def test_registry_register_returns_the_detector() -> None:
    registry = DetectorRegistry()
    detector = ReflectionDetector()
    assert registry.register(detector) is detector
