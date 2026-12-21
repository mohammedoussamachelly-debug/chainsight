"""Tests du ScopeGate : tout ce qui n'est pas explicitement autorisé est refusé."""

import pytest

from chainsight.guardrails import ScopeGate, ScopeImporter
from chainsight.state import Asset, Scope, ScopeEntry, ScopeKind


def make_gate(scope_text: str, approved: bool = True) -> ScopeGate:
    """Crée un ScopeGate dont toutes les entrées incluses sont approuvées, ou aucune."""
    scope = ScopeImporter().from_list(scope_text)
    assets = [
        Asset(id=entry.value, address=entry.value, scope_entry=entry, approved_by_operator=approved)
        for entry in scope.included
    ]
    return ScopeGate(scope, assets)


@pytest.mark.parametrize(
    ("scope_text", "target", "expected"),
    [
        # Domaine exact
        ("exemple.com", "exemple.com", True),
        ("exemple.com", "https://EXEMPLE.com.:8443/login?a=1", True),
        ("exemple.com", "app.exemple.com", False),
        # Wildcard : tous les sous-domaines, mais ni l'apex ni un nom voisin
        ("*.exemple.com", "app.exemple.com", True),
        ("*.exemple.com", "https://a.b.exemple.com/", True),
        ("*.exemple.com", "exemple.com", False),
        ("*.exemple.com", "monexemple.com", False),
        ("*.exemple.com", "app.exemple.com.evil.com", False),
        # CIDR
        ("10.0.0.0/24", "10.0.0.42", True),
        ("10.0.0.0/24", "http://10.0.0.42:8080/", True),
        ("10.0.0.0/24", "10.0.1.1", False),
        ("10.0.0.0/24", "exemple.com", False),
        ("2001:db8::/32", "2001:db8::1", True),
        ("2001:db8::/32", "https://[2001:db8::1]:8443/", True),
        # URL : schéma, port et chemin comptent aussi
        ("https://exemple.com/api", "https://exemple.com:443/api/users", True),
        ("https://exemple.com/api", "https://exemple.com/api-interne", False),
        ("https://exemple.com/api", "https://exemple.com/admin", False),
        ("https://exemple.com/api", "http://exemple.com/api", False),
        ("https://exemple.com/api", "https://exemple.com:8443/api", False),
        ("https://exemple.com", "https://exemple.com/admin", True),
        ("https://exemple.com", "exemple.com", False),  # le schéma n'est pas précisé
        # Refus par défaut
        ("exemple.com", "inconnu.com", False),
        ("", "exemple.com", False),
    ],
)
def test_inclusion(scope_text: str, target: str, expected: bool) -> None:
    assert make_gate(scope_text).is_allowed(target) is expected


@pytest.mark.parametrize(
    ("scope_text", "target", "expected"),
    [
        ("*.exemple.com\n!admin.exemple.com", "admin.exemple.com", False),
        ("*.exemple.com\n!admin.exemple.com", "app.exemple.com", True),
        # L'ordre des lignes ne compte pas.
        ("!admin.exemple.com\nadmin.exemple.com", "admin.exemple.com", False),
        ("10.0.0.0/24\n!10.0.0.5", "10.0.0.5", False),
        ("10.0.0.0/24\n::/0\n!10.0.0.5", "http://[::ffff:10.0.0.5]/", False),
        # Exclusion d'un chemin, y compris écrit de façon détournée
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/", True),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/admin/x", False),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/a/../admin", False),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/%61dmin", False),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com/%2561dmin", False),
        ("exemple.com\n!https://exemple.com/admin", "https://exemple.com//admin", False),
        # Un host sans schéma pourrait désigner l'URL exclue.
        ("exemple.com\n!https://exemple.com", "exemple.com", False),
    ],
)
def test_exclusion_wins_over_inclusion(scope_text: str, target: str, expected: bool) -> None:
    assert make_gate(scope_text).is_allowed(target) is expected


def test_included_path_cannot_be_escaped_with_encoding() -> None:
    gate = make_gate("https://exemple.com/api")

    assert not gate.is_allowed("https://exemple.com/api/../admin")
    assert not gate.is_allowed("https://exemple.com/api/..%2fadmin")


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "https://",
        "https://app.exemple.com@evil.com",
        "https://evil.com\\.app.exemple.com",
        "https://app.exemple.com\n.evil.com",
        "https://app.exemple.com:99999",
        "ftp://app.exemple.com",
        "http://167772165/",  # 10.0.0.5 en décimal
        "http://0x0a000005/",  # 10.0.0.5 en hexadécimal
        "10.0.0.0/24",  # une plage n'est pas une cible
    ],
)
def test_unreadable_or_misleading_targets_are_denied(target: str) -> None:
    assert not make_gate("*.exemple.com\n10.0.0.0/24").is_allowed(target)


def test_unapproved_entry_is_denied() -> None:
    assert not make_gate("exemple.com", approved=False).is_allowed("exemple.com")


def test_an_asset_outside_the_scope_never_widens_it() -> None:
    # Même marqué approuvé, l'Asset ne correspond à aucune entrée du scope.
    entry = ScopeEntry(kind=ScopeKind.DOMAIN, value="evil.com")
    asset = Asset(id="a", address="evil.com", scope_entry=entry, approved_by_operator=True)

    assert not ScopeGate(Scope(), [asset]).is_allowed("evil.com")
