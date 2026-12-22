"""Tests de l'EngagementGate, avec un DNS simulé."""

from typing import Any

import pytest
from pydantic import ValidationError

from chainsight.guardrails import Decision, EgressProxy, EngagementGate, ScopeGate, ScopeImporter
from chainsight.state import (
    Action,
    ActionKind,
    Asset,
    DataScope,
    EngagementPolicy,
    Mission,
    PocLevel,
)

TARGET = "app.example.com"
COLLECTOR = "collector.example.com"
OUT_OF_SCOPE = "collector.evil.test"

EVERY_POLICY = [
    pytest.param({}, id="defaut"),
    pytest.param({"poc_level": PocLevel.SAFE, "approved_by_operator": True}, id="safe"),
    pytest.param(
        {
            "poc_level": PocLevel.PROOF_OF_IMPACT,
            "allow_exfiltration": True,
            "collector_hosts": (COLLECTOR, OUT_OF_SCOPE),
            "tester_data_only": False,
            "approved_by_operator": True,
        },
        id="la-plus-permissive",
    ),
]


def impact_policy(**changes: Any) -> EngagementPolicy:  # noqa: ANN401
    """Policy qui autorise l'exfiltration, sauf si `changes` retire une condition."""
    values = {
        "poc_level": PocLevel.PROOF_OF_IMPACT,
        "allow_exfiltration": True,
        "collector_hosts": (COLLECTOR,),
        "approved_by_operator": True,
    }
    return EngagementPolicy(**{**values, **changes})


def exfiltration(host: str = COLLECTOR, data_scope: DataScope = DataScope.TESTER) -> Action:
    """Exfiltration des données du testeur vers le collecteur, par défaut."""
    return Action(kind=ActionKind.EXFILTRATION, target_host=host, data_scope=data_scope)


def decide(
    action: Action, policy: EngagementPolicy | None = None, scope_text: str = "*.example.com"
) -> Decision:
    """Soumet l'action au gate. Tout host se résout vers une IP publique."""
    scope = ScopeImporter().from_list(scope_text)
    assets = [
        Asset(id=entry.value, address=entry.value, scope_entry=entry, approved_by_operator=True)
        for entry in scope.included
    ]
    mission = Mission(id="m", name="Test", scope=scope)
    if policy:
        mission = Mission(id="m", name="Test", scope=scope, policy=policy)
    proxy = EgressProxy(ScopeGate(scope, assets), lambda host: ["93.184.216.34"])
    return EngagementGate().allows(action, mission, proxy)


def test_mission_policy_is_safe_by_default() -> None:
    policy = Mission(id="m", name="T", scope=ScopeImporter().from_list("example.com")).policy

    assert policy.poc_level is PocLevel.SAFE
    assert not policy.allow_exfiltration
    assert policy.collector_hosts == ()
    assert policy.tester_data_only
    assert not policy.approved_by_operator


def test_policy_cannot_be_modified() -> None:
    with pytest.raises(ValidationError):
        EngagementPolicy().poc_level = PocLevel.PROOF_OF_IMPACT


def test_invalid_collector_is_rejected() -> None:
    with pytest.raises(ValidationError):
        impact_policy(collector_hosts=("https://collector.example.com/x",))


@pytest.mark.parametrize("kind", [ActionKind.IDENTIFY, ActionKind.PROBE])
@pytest.mark.parametrize("values", EVERY_POLICY)
def test_benign_actions_are_allowed_in_scope_only(kind: ActionKind, values: dict[str, Any]) -> None:
    policy = EngagementPolicy(**values)
    in_scope = decide(Action(kind=kind, target_host=TARGET), policy)
    out_of_scope = decide(Action(kind=kind, target_host=OUT_OF_SCOPE), policy)

    assert in_scope.allowed
    assert not in_scope.must_report
    assert not out_of_scope.allowed
    assert "hors du périmètre" in out_of_scope.reason


@pytest.mark.parametrize("kind", [ActionKind.EXFILTRATION, ActionKind.OTHER])
def test_safe_level_denies_exfiltration_and_proof_of_impact(kind: ActionKind) -> None:
    # Tout le reste est permis : le refus vient donc uniquement du niveau.
    action = Action(kind=kind, target_host=COLLECTOR, data_scope=DataScope.TESTER)
    decision = decide(action, impact_policy(poc_level=PocLevel.SAFE))

    assert not decision.allowed
    assert "exige le niveau proof_of_impact" in decision.reason
    assert decision.must_report


@pytest.mark.parametrize("kind", [ActionKind.EXFILTRATION, ActionKind.OTHER])
def test_unapproved_policy_is_treated_as_safe(kind: ActionKind) -> None:
    action = Action(kind=kind, target_host=COLLECTOR, data_scope=DataScope.TESTER)
    decision = decide(action, impact_policy(approved_by_operator=False))

    assert not decision.allowed
    assert "non approuvée" in decision.reason


# La casse et le point final ne changent pas le host désigné.
@pytest.mark.parametrize("host", [COLLECTOR, "Collector.Example.com."])
def test_exfiltration_to_a_declared_in_scope_collector_is_allowed(host: str) -> None:
    decision = decide(exfiltration(host), impact_policy())

    assert decision.allowed
    assert decision.must_report


@pytest.mark.parametrize(
    ("action", "changes", "reason"),
    [
        pytest.param(exfiltration(), {"allow_exfiltration": False}, "non autorisée", id="accord"),
        pytest.param(exfiltration(TARGET), {}, "collecteur non déclaré", id="non-declare"),
        pytest.param(
            exfiltration(OUT_OF_SCOPE),
            {"collector_hosts": (OUT_OF_SCOPE,)},
            "hors du périmètre",
            id="declare-mais-hors-scope",
        ),
        pytest.param(exfiltration("pas un host"), {}, "host invalide", id="host-invalide"),
    ],
)
def test_exfiltration_is_denied_if_a_condition_is_missing(
    action: Action, changes: dict[str, Any], reason: str
) -> None:
    decision = decide(action, impact_policy(**changes))

    assert not decision.allowed
    assert reason in decision.reason
    assert decision.must_report


def test_tester_data_only_is_enforced() -> None:
    action = exfiltration(data_scope=DataScope.THIRD_PARTY)

    assert not decide(action, impact_policy()).allowed
    assert decide(action, impact_policy(tester_data_only=False)).allowed


def test_data_is_considered_third_party_by_default() -> None:
    action = Action(kind=ActionKind.EXFILTRATION, target_host=COLLECTOR)

    assert "données du testeur" in decide(action, impact_policy()).reason


@pytest.mark.parametrize("values", EVERY_POLICY)
def test_destructive_action_is_always_denied_and_reported(values: dict[str, Any]) -> None:
    action = Action(kind=ActionKind.DESTRUCTIVE, target_host=TARGET, data_scope=DataScope.TESTER)
    decision = decide(action, EngagementPolicy(**values))

    assert not decision.allowed
    assert "destructive" in decision.reason
    assert decision.must_report


def test_other_action_requires_scope_and_is_reported() -> None:
    allowed = decide(Action(kind=ActionKind.OTHER, target_host=TARGET), impact_policy())
    denied = decide(Action(kind=ActionKind.OTHER, target_host=OUT_OF_SCOPE), impact_policy())

    assert allowed.allowed
    assert allowed.must_report
    assert not denied.allowed
    assert denied.must_report


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        pytest.param(f"https://{TARGET}/v1/users", True, id="chemin-couvert"),
        pytest.param(f"https://{TARGET}/v1/logout", False, id="chemin-exclu"),
        pytest.param(f"https://{TARGET}/v2", False, id="chemin-non-couvert"),
        pytest.param(f"http://{TARGET}/v1/users", False, id="autre-schema"),
    ],
)
def test_action_url_is_checked_against_the_whole_scope_rule(url: str, allowed: bool) -> None:
    scope_text = f"https://{TARGET}/v1\n!https://{TARGET}/v1/logout"
    action = Action(kind=ActionKind.PROBE, target_host=TARGET, url=url)

    assert decide(action, scope_text=scope_text).allowed is allowed


def test_action_url_must_match_the_target_host() -> None:
    with pytest.raises(ValidationError):
        Action(kind=ActionKind.PROBE, target_host=TARGET, url=f"https://{OUT_OF_SCOPE}/")


def test_unknown_kind_is_denied() -> None:
    # model_construct contourne la validation, comme le ferait un futur type oublié dans le gate.
    action = Action.model_construct(kind="nouveau", target_host=TARGET)
    decision = decide(action, impact_policy())

    assert not decision.allowed
    assert "non prévu" in decision.reason
