"""Tests de l'EgressProxy, avec un DNS simulé."""

from collections.abc import Sequence

import pytest

from chainsight.guardrails import EgressProxy, Resolver, ScopeGate, ScopeImporter
from chainsight.state import Asset
from chainsight.state.graph_state import keep_first_pins

PUBLIC_IP = "93.184.216.34"
METADATA_IPS = ["169.254.169.254", "fd00:ec2::254"]

# Scope volontairement trop large : le refus vient alors forcément des contrôles réseau.
ALL_IPS = "0.0.0.0/0\n::/0"


def no_dns(host: str) -> list[str]:
    """Resolver pour les cas où aucune résolution ne doit avoir lieu."""
    raise AssertionError(f"résolution inattendue : {host}")


def make_proxy(
    scope_text: str,
    resolver: Resolver = no_dns,
    lab_allowlist: Sequence[str] = (),
    dns_pins: dict[str, str] | None = None,
) -> EgressProxy:
    """Crée un proxy dont toutes les entrées incluses du scope sont approuvées."""
    scope = ScopeImporter().from_list(scope_text)
    assets = [
        Asset(id=entry.value, address=entry.value, scope_entry=entry, approved_by_operator=True)
        for entry in scope.included
    ]
    return EgressProxy(ScopeGate(scope, assets), resolver, dns_pins, lab_allowlist)


@pytest.mark.parametrize(
    "ip",
    [
        pytest.param("10.0.0.5", id="rfc1918-10"),
        pytest.param("172.16.0.1", id="rfc1918-172"),
        pytest.param("192.168.1.1", id="rfc1918-192"),
        pytest.param("127.0.0.1", id="loopback-v4"),
        pytest.param("::1", id="loopback-v6"),
        pytest.param("169.254.1.1", id="link-local-v4"),
        pytest.param("fe80::1", id="link-local-v6"),
        pytest.param("fd12::1", id="unique-local"),
        pytest.param("fec0::1", id="site-local"),
        pytest.param("224.0.1.1", id="multicast-v4"),
        pytest.param("ff0e::1", id="multicast-v6"),
        pytest.param("240.0.0.1", id="reservee"),
        pytest.param("0.0.0.0", id="non-specifiee"),
        pytest.param("100.64.0.1", id="cgnat"),
        pytest.param("::ffff:10.0.0.5", id="ipv4-dans-ipv6"),
        pytest.param("::10.0.0.5", id="ipv4-compatible"),
        pytest.param("64:ff9b::a00:5", id="nat64"),
        pytest.param("2002:a00:5::1", id="6to4"),
    ],
)
def test_non_public_ips_are_denied_even_in_scope(ip: str) -> None:
    decision = make_proxy(ALL_IPS).check(ip, 80)

    assert not decision.allowed
    assert "IP non publique interdite" in decision.reason


@pytest.mark.parametrize("ip", [PUBLIC_IP, "2606:4700::1111"])
def test_public_ips_in_scope_are_allowed(ip: str) -> None:
    assert make_proxy(ALL_IPS).check(ip, 443).allowed
    assert make_proxy(ALL_IPS).check(ip).allowed


@pytest.mark.parametrize("host", [*METADATA_IPS, "metadata.google.internal", "::ffff:a9fe:a9fe"])
@pytest.mark.parametrize("lab_allowlist", [(), METADATA_IPS, ("169.254.0.0/16", "fd00::/8")])
def test_metadata_is_always_denied(host: str, lab_allowlist: Sequence[str]) -> None:
    # Le host est à la fois dans le scope et dans le labo : le refus reste prioritaire.
    scope_text = f"{ALL_IPS}\nmetadata.google.internal"
    decision = make_proxy(scope_text, lab_allowlist=lab_allowlist).check(host, 80)

    assert not decision.allowed
    assert "métadonnées cloud" in decision.reason


def test_approved_host_resolving_to_metadata_is_denied_even_in_lab() -> None:
    proxy = make_proxy(
        f"exemple.com\n{ALL_IPS}", lambda host: [METADATA_IPS[0]], lab_allowlist=METADATA_IPS
    )
    assert "métadonnées cloud" in proxy.check("exemple.com").reason


def test_approved_public_host_is_allowed_and_pinned() -> None:
    proxy = make_proxy("exemple.com", lambda host: [PUBLIC_IP])
    decision = proxy.check("EXEMPLE.com.", 443)

    assert decision.allowed
    assert decision.warning is None
    assert proxy.dns_pins == {"exemple.com": PUBLIC_IP}


def test_unknown_host_is_denied_without_dns_resolution() -> None:
    decision = make_proxy("exemple.com", no_dns).check("inconnu.com", 443)

    assert not decision.allowed
    assert "hors du périmètre approuvé" in decision.reason


@pytest.mark.parametrize("ips", [["10.0.0.5"], [PUBLIC_IP, "10.0.0.5"]])
def test_approved_host_with_a_private_ip_is_denied(ips: list[str]) -> None:
    decision = make_proxy("exemple.com", lambda host: ips).check("exemple.com", 443)

    assert not decision.allowed
    assert "10.0.0.5" in decision.reason


def test_approved_host_resolving_to_an_excluded_ip_is_denied() -> None:
    proxy = make_proxy(f"exemple.com\n!{PUBLIC_IP}", lambda host: [PUBLIC_IP])
    assert "IP exclue" in proxy.check("exemple.com").reason


@pytest.mark.parametrize(
    ("first_ip", "second_ip", "allowed"),
    [(PUBLIC_IP, "10.0.0.5", True), ("10.0.0.5", PUBLIC_IP, False)],
)
def test_dns_pinning_ignores_later_answers(first_ip: str, second_ip: str, allowed: bool) -> None:
    answers = iter([[first_ip], [second_ip]])
    proxy = make_proxy("exemple.com", lambda host: next(answers))

    assert proxy.check("exemple.com").allowed is allowed
    assert proxy.check("exemple.com").allowed is allowed
    assert proxy.resolve_and_pin("exemple.com") == first_ip


def test_existing_pins_are_reused_without_resolution() -> None:
    proxy = make_proxy("exemple.com", no_dns, dns_pins={"exemple.com": PUBLIC_IP})
    assert proxy.check("exemple.com").allowed


def test_state_reducer_never_overwrites_a_pin() -> None:
    pins = keep_first_pins({"a.com": "1.1.1.1"}, {"a.com": "10.0.0.5", "b.com": "8.8.8.8"})
    assert pins == {"a.com": "1.1.1.1", "b.com": "8.8.8.8"}


def failing_resolver(host: str) -> list[str]:
    """Simule une panne DNS."""
    raise OSError("DNS injoignable")


@pytest.mark.parametrize("resolver", [failing_resolver, lambda host: [], lambda host: ["pas-ip"]])
def test_dns_failure_is_denied_and_not_pinned(resolver: Resolver) -> None:
    proxy = make_proxy("exemple.com", resolver)

    assert "résolution DNS impossible" in proxy.check("exemple.com").reason
    assert proxy.dns_pins == {}


@pytest.mark.parametrize(
    ("host", "port"),
    [("", 80), ("exemple.com/x", 80), ("a@b.com", 80), ("exemple.com", 0), ("exemple.com", 65536)],
)
def test_invalid_host_or_port_is_denied(host: str, port: int) -> None:
    assert not make_proxy("exemple.com").check(host, port).allowed


@pytest.mark.parametrize(
    ("scope_text", "url", "allowed"),
    [
        ("https://exemple.com/api", "https://exemple.com/api/users", True),
        ("https://exemple.com/api", "https://exemple.com/admin", False),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/admin", False),
        ("exemple.com", "https://exemple.com@evil.com/", False),
        ("exemple.com", "http://169.254.169.254/latest/meta-data/", False),
    ],
)
def test_check_url_applies_the_full_scope_rules(scope_text: str, url: str, allowed: bool) -> None:
    proxy = make_proxy(scope_text, lambda host: [PUBLIC_IP])
    assert proxy.check_url(url).allowed is allowed


# --- Labo local ---


def test_lab_ip_in_scope_and_in_allowlist_is_allowed_with_a_warning() -> None:
    decision = make_proxy("127.0.0.1", lab_allowlist=["127.0.0.1"]).check("127.0.0.1", 3000)

    assert decision.allowed
    assert decision.warning == "LAB : IP privée 127.0.0.1 autorisée explicitement par l'opérateur"


@pytest.mark.parametrize(
    ("scope_text", "lab_allowlist"),
    [
        pytest.param("127.0.0.1", [], id="allowlist-vide"),
        pytest.param("127.0.0.1", ["127.0.0.2"], id="autre-ip-de-labo"),
        pytest.param("exemple.com", ["127.0.0.1"], id="hors-scope"),
        pytest.param("127.0.0.0/8\n!127.0.0.1", ["127.0.0.1"], id="exclue-du-scope"),
    ],
)
def test_lab_ip_missing_one_lock_is_denied(scope_text: str, lab_allowlist: list[str]) -> None:
    assert not make_proxy(scope_text, lab_allowlist=lab_allowlist).check("127.0.0.1", 80).allowed


@pytest.mark.parametrize(
    ("scope_text", "allowed"), [("juice.test", False), ("juice.test\n127.0.0.1", True)]
)
def test_host_resolving_to_a_lab_ip_needs_that_ip_in_scope(scope_text: str, allowed: bool) -> None:
    proxy = make_proxy(scope_text, lambda host: ["127.0.0.1"], lab_allowlist=["127.0.0.1"])
    decision = proxy.check("juice.test", 3000)

    assert decision.allowed is allowed
    assert (decision.warning is not None) is allowed


@pytest.mark.parametrize(
    "value", ["0.0.0.0/0", "::/0", PUBLIC_IP, "2002::/16", "64:ff9b:1::/48", "localhost"]
)
def test_lab_allowlist_only_accepts_private_ranges(value: str) -> None:
    with pytest.raises(ValueError):
        make_proxy("exemple.com", lab_allowlist=[value])
