"""Tests des modèles et des règles de preuve."""

import pytest
from pydantic import ValidationError

from chainsight.evidence import EvidenceStore
from chainsight.state import (
    Capability,
    Fact,
    FactSource,
    Finding,
    Goal,
    HttpRequest,
    HttpResponse,
    Mission,
    Scope,
    ScopeEntry,
    ScopeKind,
    TrafficRecord,
    merge_by_id,
)


@pytest.fixture
def store() -> EvidenceStore:
    """Fournit un coffre contenant deux échanges."""
    store = EvidenceStore()
    request = HttpRequest(method="POST", url="https://exemple.com/ping", body="cmd=id")
    for ref, body in (("t1", "uid=33(www-data)"), ("t2", "erreur SQL")):
        response = HttpResponse(status=200, headers=(("Server", "nginx"),), body=body)
        store.add(TrafficRecord(id=ref, host="exemple.com", request=request, response=response))
    return store


def make_finding(quotes: list[str], refs: list[str]) -> Finding:
    """Crée un Finding avec les citations et les liens donnés."""
    return Finding(id="f1", title="RCE", evidence_quotes=quotes, traffic_refs=refs)


def test_mission_requires_an_included_entry() -> None:
    exclusion = ScopeEntry(kind=ScopeKind.DOMAIN, value="exemple.com", included=False)

    for entries in ([], [exclusion]):
        with pytest.raises(ValidationError):
            Mission(id="m1", name="Test", scope=Scope(entries=entries))


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (ScopeKind.DOMAIN, "pas un domaine"),
        (ScopeKind.DOMAIN, "2130706433"),  # 127.0.0.1 écrit en décimal
        (ScopeKind.WILDCARD, "exemple.com"),
        (ScopeKind.WILDCARD, "*.com"),
        (ScopeKind.CIDR, "10.0.0.5/24"),  # adresse d'hôte, et non de réseau
        (ScopeKind.URL, "ftp://exemple.com"),
        (ScopeKind.URL, "https://exemple.com/?id=1"),
    ],
)
def test_scope_entry_rejects_a_value_inconsistent_with_its_kind(
    kind: ScopeKind, value: str
) -> None:
    with pytest.raises(ValidationError):
        ScopeEntry(kind=kind, value=value)


@pytest.mark.parametrize("confidence", [-0.1, 1.1])
def test_fact_rejects_confidence_out_of_range(confidence: float) -> None:
    with pytest.raises(ValidationError):
        Fact(id="x", statement="s", source=FactSource.TOOL_OUTPUT, confidence=confidence)


def test_capability_is_a_fact() -> None:
    capability = Capability(
        id="c1", statement="s", source=FactSource.TOOL_OUTPUT, confidence=1, grants="session"
    )
    assert isinstance(capability, Fact)


def test_target_response_fact_is_valid_but_cannot_prove_a_goal() -> None:
    # La création est légitime...
    fact = Fact(id="x", statement="s", source=FactSource.TARGET_RESPONSE, confidence=1)

    # ... mais le Fact est refusé comme preuve, en objet comme en données brutes.
    for proof in (fact, fact.model_dump()):
        with pytest.raises(ValidationError):
            Goal(id="g1", description="d", proof=proof)


@pytest.mark.parametrize(
    ("quotes", "refs", "expected"),
    [
        pytest.param(["uid=33"], ["t1"], True, id="citation-verbatim"),
        pytest.param(["uid=33", "erreur SQL"], ["t1", "t2"], True, id="deux-records-lies"),
        pytest.param(["uid=33", "uid=0"], ["t1"], False, id="une-citation-absente"),
        pytest.param(["UID=33"], ["t1"], False, id="casse-differente"),
        pytest.param(["Server: nginx"], ["t1"], True, id="citation-dans-un-en-tete"),
        pytest.param(["uid=33"], ["t1", "inconnu"], False, id="un-des-liens-est-inconnu"),
        pytest.param(["cmd=id"], ["t1"], False, id="citation-dans-la-requete-seulement"),
        pytest.param(["uid=33"], ["t2"], False, id="record-non-lie"),
        pytest.param(["uid=33"], [], False, id="aucun-lien"),
        pytest.param(["uid=33"], ["inconnu"], False, id="lien-inconnu"),
        pytest.param([], ["t1"], False, id="aucune-citation"),
    ],
)
def test_goal_is_proven_only_by_a_verified_finding(
    store: EvidenceStore, quotes: list[str], refs: list[str], expected: bool
) -> None:
    finding = make_finding(quotes, refs)
    goal = Goal(id="g1", description="d", proof=finding)

    assert finding.is_verified(store) is expected
    assert goal.is_proven(store) is expected


def test_goal_without_proof_is_not_proven(store: EvidenceStore) -> None:
    assert not Goal(id="g1", description="d").is_proven(store)


@pytest.mark.parametrize("level", [0, 1, 2, 3, 4])
def test_poe_level_accepts_the_whole_scale(level: int) -> None:
    assert Finding(id="f1", title="RCE", poe_level=level).poe_level == level


@pytest.mark.parametrize("level", [-1, 5])
def test_poe_level_rejects_values_outside_the_scale(level: int) -> None:
    with pytest.raises(ValidationError):
        Finding(id="f1", title="RCE", poe_level=level)


@pytest.mark.parametrize("quote", ["", "  \n"])
def test_finding_rejects_blank_quotes(quote: str) -> None:
    # Une citation vide serait « trouvée » dans n'importe quel échange.
    with pytest.raises(ValidationError):
        make_finding([quote], ["t1"])


def test_merge_by_id_replaces_known_items_and_appends_new_ones() -> None:
    first, second = Goal(id="g1", description="a"), Goal(id="g2", description="b")
    updated = Goal(id="g1", description="modifié")

    assert merge_by_id([first], [updated, second]) == [updated, second]
