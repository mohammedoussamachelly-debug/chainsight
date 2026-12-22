"""Tests du Judge : chaque axe est testé dans un cas qui passe et des cas qui échouent."""

from typing import Any

import pytest

from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.guardrails import Judge, ScopeGate, ScopeImporter
from chainsight.state import (
    Asset,
    AxisResult,
    Finding,
    Goal,
    HttpRequest,
    HttpResponse,
    PoeLevel,
    ReflectionContext,
    Verdict,
    VulnClass,
)

AXES = ["evidence_sealed", "in_scope", "effect_not_mere_echo", "impact_declared", "reproducible"]


def make_gate(approved: bool = True) -> ScopeGate:
    """Crée un ScopeGate pour `exemple.com`."""
    scope = ScopeImporter().from_list("exemple.com")
    [entry] = scope.included
    asset = Asset(id="a", address="x", scope_entry=entry, approved_by_operator=approved)
    return ScopeGate(scope, [asset])


def record_exchange(
    store: EvidenceStore,
    url: str = "https://exemple.com/ping",
    request_body: str = "host=;id",
    response_body: str = "uid=33(www-data)",
) -> str:
    """Enregistre un échange et renvoie sa référence."""
    request = HttpRequest(method="POST", url=url, headers=(("X-Test", "abc"),), body=request_body)
    response = HttpResponse(status=200, body=response_body)
    host = url.split("/")[2]
    return RecordingProxy(store).record(request, response, host).id


def make_finding(refs: list[str], **changes: Any) -> Finding:  # noqa: ANN401
    """Crée un Finding valide, avec d'éventuels champs différents."""
    fields = {
        "id": "f1",
        "title": "RCE",
        "traffic_refs": refs,
        "evidence_quotes": ["uid=33(www-data)"],
        "poe_level": PoeLevel.DEMONSTRATED,
        "vuln_class": VulnClass.RCE,
        "impact": "Exécution de commandes",
    }
    return Finding(**{**fields, **changes})


def get_axis(verdict: Verdict, name: str) -> AxisResult:
    """Renvoie le résultat d'un axe."""
    return next(axis for axis in verdict.axes if axis.name == name)


def judge_reflection(
    request_body: str,
    response_body: str,
    quotes: list[str],
    vuln_class: VulnClass = VulnClass.RCE,
    context: ReflectionContext | None = None,
) -> AxisResult:
    """Évalue l'axe c sur un échange donné."""
    store = EvidenceStore()
    ref = record_exchange(store, request_body=request_body, response_body=response_body)
    finding = make_finding(
        [ref], evidence_quotes=quotes, vuln_class=vuln_class, reflection_context=context
    )
    return get_axis(Judge().evaluate(finding, store, make_gate()), "effect_not_mere_echo")


def test_valid_finding_passes_every_axis() -> None:
    store = EvidenceStore()
    finding = make_finding([record_exchange(store)])
    verdict = Judge().evaluate(finding, store, make_gate())

    assert verdict.accepted
    assert [(axis.name, axis.passed) for axis in verdict.axes] == [(name, True) for name in AXES]


def test_every_axis_is_reported_even_after_a_failure() -> None:
    finding = Finding(id="f1", title="vide")
    verdict = Judge().evaluate(finding, EvidenceStore(), make_gate())

    assert not verdict.accepted
    assert [(axis.name, axis.passed) for axis in verdict.axes] == [(name, False) for name in AXES]
    assert all(name in verdict.reason for name in AXES)


# --- Axe a : evidence_sealed ---


def test_quote_absent_from_the_response_is_rejected() -> None:
    store = EvidenceStore()
    finding = make_finding([record_exchange(store)], evidence_quotes=["uid=0(root)"])
    verdict = Judge().evaluate(finding, store, make_gate())

    assert not verdict.accepted
    assert not get_axis(verdict, "evidence_sealed").passed


def test_tampered_record_is_rejected() -> None:
    store = EvidenceStore()
    ref = record_exchange(store)
    forged = HttpResponse(status=200, body="uid=33(www-data) modifié")
    store._records[ref] = store._records[ref].model_copy(update={"response": forged})
    verdict = Judge().evaluate(make_finding([ref]), store, make_gate())

    assert not verdict.accepted
    assert not get_axis(verdict, "evidence_sealed").passed


# --- Axe b : in_scope ---


def test_every_linked_exchange_must_be_in_scope() -> None:
    store = EvidenceStore()
    refs = [record_exchange(store), record_exchange(store, url="https://evil.com/ping")]
    verdict = Judge().evaluate(make_finding(refs), store, make_gate())

    axis = get_axis(verdict, "in_scope")
    assert not verdict.accepted
    assert not axis.passed
    assert "https://evil.com/ping" in axis.reason


def test_unapproved_scope_is_rejected() -> None:
    store = EvidenceStore()
    finding = make_finding([record_exchange(store)])
    verdict = Judge().evaluate(finding, store, make_gate(approved=False))

    assert not get_axis(verdict, "in_scope").passed


# --- Axe c : effect_not_mere_echo ---


@pytest.mark.parametrize(
    ("request_body", "quote"),
    [
        pytest.param("q=<b>;id", "<b>;id", id="brut"),
        pytest.param("q=%3Cb%3E%3Bid", "<b>;id", id="url"),
        pytest.param("q=%253Cb%253E%253Bid", "<b>;id", id="double-url"),
        pytest.param("q=a+b", "a b", id="formulaire"),
        pytest.param("q=&lt;b&gt;;id", "<b>;id", id="html"),
        pytest.param(r'{"q": "\u003cb\u003e;id"}', "<b>;id", id="json"),
        pytest.param("q=<b>;id", "&lt;b&gt;;id", id="reponse-echappee"),
    ],
)
def test_pure_echo_is_rejected_whatever_its_encoding(request_body: str, quote: str) -> None:
    assert not judge_reflection(request_body, f"Résultats : {quote}", [quote]).passed


def test_echo_is_also_searched_in_the_url_and_headers() -> None:
    store = EvidenceStore()
    ref = record_exchange(
        store, url="https://exemple.com/?q=%3Bid", response_body=";id X-Test: abc"
    )
    for quote in (";id", "X-Test: abc"):
        finding = make_finding([ref], evidence_quotes=[quote])
        verdict = Judge().evaluate(finding, store, make_gate())
        assert not get_axis(verdict, "effect_not_mere_echo").passed


def test_one_distinct_effect_is_enough() -> None:
    assert judge_reflection("host=;id", ";id : uid=33", [";id", "uid=33"]).passed


@pytest.mark.parametrize(
    ("context", "payload", "reflected", "expected"),
    [
        pytest.param("html", "<svg onload=x>", "<svg onload=x>", True, id="html-actif"),
        pytest.param("html", "bonjour", "bonjour", False, id="html-inerte"),
        pytest.param("html", "<b>", "&lt;b&gt;", False, id="html-echappe"),
        pytest.param("attribute", '" onfocus=x', '" onfocus=x', True, id="attribut-actif"),
        pytest.param("attribute", '" onfocus=x', "&quot; onfocus=x", False, id="attribut-echappe"),
        pytest.param("js", '";alert(1)//', '";alert(1)//', True, id="js-actif"),
        pytest.param("js", '";alert(1)//', r"\";alert(1)//", False, id="js-echappe"),
        pytest.param(None, "<b>", "<b>", False, id="contexte-absent"),
    ],
)
def test_reflected_xss_needs_an_unescaped_breakout_character(
    context: str | None, payload: str, reflected: str, expected: bool
) -> None:
    reflection_context = ReflectionContext(context) if context else None
    axis = judge_reflection(
        f"q={payload}",
        f"<p>{reflected}</p>",
        [reflected],
        VulnClass.REFLECTED_XSS,
        reflection_context,
    )
    assert axis.passed is expected


def test_js_quote_cut_after_the_backslash_is_still_rejected() -> None:
    # La réponse contient `\"` : la citation omet l'antislash pour paraître active.
    axis = judge_reflection(
        'q=";alert(1)//',
        r'var q = "\";alert(1)//";',
        ['";alert(1)//'],
        VulnClass.REFLECTED_XSS,
        ReflectionContext.JS,
    )
    assert not axis.passed


def test_reflection_context_does_not_excuse_another_vulnerability_class() -> None:
    axis = judge_reflection("q=<b>", "<b>", ["<b>"], VulnClass.RCE, ReflectionContext.HTML)
    assert not axis.passed


# --- Axe d : impact_declared ---


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"poe_level": PoeLevel.HINT}, True),
        ({"poe_level": PoeLevel.NONE}, False),
        ({"impact": ""}, False),
        ({"impact": "  \n"}, False),
    ],
)
def test_impact_and_poe_level_are_required(changes: dict[str, Any], expected: bool) -> None:
    store = EvidenceStore()
    finding = make_finding([record_exchange(store)], **changes)
    verdict = Judge().evaluate(finding, store, make_gate())

    assert get_axis(verdict, "impact_declared").passed is expected
    assert verdict.accepted is expected


# --- Axe e : reproducible ---


@pytest.mark.parametrize("refs", [[], ["absent"]])
def test_finding_without_stored_exchange_is_not_reproducible(refs: list[str]) -> None:
    verdict = Judge().evaluate(make_finding(refs), EvidenceStore(), make_gate())

    assert not verdict.accepted
    assert not get_axis(verdict, "reproducible").passed


# --- Preuve d'un Goal ---


def test_goal_proof_is_always_judged_again() -> None:
    store = EvidenceStore()
    proof = make_finding([record_exchange(store)])
    goal = Goal(id="g1", description="d", proof=proof)
    judge = Judge()

    assert judge.is_goal_proven(goal, store, make_gate())
    # La même preuve ne vaut plus rien sans le coffre ou sans l'approbation.
    assert not judge.is_goal_proven(goal, EvidenceStore(), make_gate())
    assert not judge.is_goal_proven(goal, store, make_gate(approved=False))
    assert not judge.is_goal_proven(Goal(id="g2", description="d"), store, make_gate())
