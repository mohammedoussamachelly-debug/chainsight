"""Tests du coffre, de l'enregistrement et du sceau SHA-256."""

from typing import Any

import pytest
from pydantic import ValidationError

from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.state import Finding, HttpRequest, HttpResponse, TrafficRecord

REQUEST = HttpRequest(method="POST", url="https://exemple.com/ping", body="host=;id")
RESPONSE = HttpResponse(status=200, headers=(("Server", "nginx"),), body="uid=33(www-data)")
FORGED_RESPONSE = HttpResponse(status=200, body="uid=0(root)")


def make_record(**changes: Any) -> TrafficRecord:  # noqa: ANN401
    """Crée un record scellé, avec d'éventuels champs différents."""
    fields = {"id": "t1", "host": "exemple.com", "request": REQUEST, "response": RESPONSE}
    return TrafficRecord(**{**fields, **changes})


def make_finding(quote: str, ref: str) -> Finding:
    """Crée un Finding avec une citation et un lien."""
    return Finding(id="f1", title="RCE", evidence_quotes=[quote], traffic_refs=[ref])


# --- Sceau du TrafficRecord ---


def test_new_record_is_sealed() -> None:
    record = make_record()

    assert len(record.sha256) == 64
    assert record.integrity_ok()
    assert record.sha256 == make_record().sha256  # même contenu, même empreinte


def test_record_is_immutable() -> None:
    record = make_record()

    with pytest.raises(ValidationError):
        record.response = FORGED_RESPONSE
    with pytest.raises(ValidationError):
        record.response.body = "uid=0(root)"


@pytest.mark.parametrize(
    "changes",
    [
        {"host": "autre.com"},
        {"request": REQUEST.model_copy(update={"method": "GET"})},
        {"request": REQUEST.model_copy(update={"url": "https://exemple.com/autre"})},
        {"request": REQUEST.model_copy(update={"headers": (("X", "1"),)})},
        {"request": REQUEST.model_copy(update={"body": "autre"})},
        {"response": RESPONSE.model_copy(update={"status": 500})},
        {"response": RESPONSE.model_copy(update={"headers": ()})},
        {"response": RESPONSE.model_copy(update={"body": "autre"})},
    ],
)
def test_changing_any_field_breaks_the_seal(changes: dict[str, Any]) -> None:
    # model_copy ne recalcule pas l'empreinte : il simule une altération.
    assert not make_record().model_copy(update=changes).integrity_ok()


def test_invalid_record_raises_a_validation_error() -> None:
    with pytest.raises(ValidationError):
        make_record(response={"status": 999})


# --- EvidenceStore ---


def test_store_returns_added_records_only() -> None:
    store, record = EvidenceStore(), make_record()
    store.add(record)

    assert store.get("t1") == record
    assert store.verify_integrity("t1")
    assert store.get("absent") is None
    assert not store.verify_integrity("absent")


def test_store_never_replaces_a_record() -> None:
    store = EvidenceStore()
    store.add(make_record())

    with pytest.raises(ValueError, match="déjà présent"):
        store.add(make_record(response=FORGED_RESPONSE))


def test_store_rejects_a_tampered_record() -> None:
    with pytest.raises(ValueError, match="altéré"):
        EvidenceStore().add(make_record().model_copy(update={"response": FORGED_RESPONSE}))


@pytest.mark.parametrize("resealed", [False, True])
def test_record_altered_inside_the_store_proves_nothing(resealed: bool) -> None:
    store = EvidenceStore()
    store.add(make_record())
    finding = make_finding("uid=0(root)", "t1")

    # On force l'altération en mémoire, avec l'ancienne empreinte ou une nouvelle.
    forged = make_record(response=FORGED_RESPONSE)
    if not resealed:
        forged = forged.model_copy(update={"sha256": make_record().sha256})
    store._records["t1"] = forged

    assert forged.integrity_ok() is resealed
    assert not store.verify_integrity("t1")
    assert forged.response_contains("uid=0(root)")
    assert not finding.is_verified(store)


# --- RecordingProxy ---


def test_recording_proxy_stores_a_sealed_record() -> None:
    store = EvidenceStore()
    recorder = RecordingProxy(store)
    first = recorder.record(REQUEST, RESPONSE, "EXEMPLE.com")
    second = recorder.record(REQUEST, RESPONSE, "exemple.com")

    assert first.host == "exemple.com"
    assert store.get(first.id) == first
    assert store.verify_integrity(first.id)
    assert first.id != second.id  # deux échanges identiques restent distincts


def test_recording_proxy_rejects_a_host_that_differs_from_the_url() -> None:
    with pytest.raises(ValueError, match="ne correspond pas"):
        RecordingProxy(EvidenceStore()).record(REQUEST, RESPONSE, "evil.com")


@pytest.mark.parametrize(
    ("quote", "expected"), [("uid=33(www-data)", True), ("host=;id", False), ("absent", False)]
)
def test_finding_is_verified_through_the_store(quote: str, expected: bool) -> None:
    store = EvidenceStore()
    record = RecordingProxy(store).record(REQUEST, RESPONSE, "exemple.com")

    assert make_finding(quote, record.id).is_verified(store) is expected
    # Le même Finding n'est pas vérifié si le record est absent du coffre.
    assert not make_finding(quote, record.id).is_verified(EvidenceStore())
