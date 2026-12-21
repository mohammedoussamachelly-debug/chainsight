"""Tests de l'import du périmètre."""

from typing import Any

import pytest

from chainsight.guardrails import ScopeImporter
from chainsight.state import ScopeEntry, ScopeKind


def import_burp(
    include: list[dict[str, Any]], exclude: list[dict[str, Any]] | None = None
) -> list[ScopeEntry]:
    """Importe des règles Burp et renvoie les entrées obtenues."""
    scope = {"advanced_mode": True, "include": include, "exclude": exclude or []}
    return ScopeImporter().from_burp_json({"target": {"scope": scope}}).entries


def test_from_list_recognizes_every_kind() -> None:
    text = """
    # commentaire
    Exemple.com            # commentaire en fin de ligne
    *.exemple.com
    10.0.0.0/24
    10.0.1.5
    https://app.exemple.com/api
    !admin.exemple.com
    """
    entries = ScopeImporter().from_list(text).entries

    assert [(entry.kind, entry.value, entry.included) for entry in entries] == [
        (ScopeKind.DOMAIN, "exemple.com", True),
        (ScopeKind.WILDCARD, "*.exemple.com", True),
        (ScopeKind.CIDR, "10.0.0.0/24", True),
        (ScopeKind.CIDR, "10.0.1.5/32", True),
        (ScopeKind.URL, "https://app.exemple.com/api", True),
        (ScopeKind.DOMAIN, "admin.exemple.com", False),
    ]
    assert all(entry.warning is None for entry in entries)


@pytest.mark.parametrize(
    "line", ["pas valide", "!", "exemple.com:8443", "*.exemple.com:abc", "https://*.exemple.com"]
)
def test_from_list_reports_the_invalid_line(line: str) -> None:
    with pytest.raises(ValueError, match="ligne 2"):
        ScopeImporter().from_list(f"exemple.com\n{line}")


@pytest.mark.parametrize(
    ("line", "warning"),
    [
        ("*.exemple.com:443", "port 443 ignoré → périmètre élargi à tous les ports"),
        ("!*.exemple.com:443", "port 443 ignoré → exclusion élargie à tous les ports"),
    ],
)
def test_from_list_warns_when_a_wildcard_port_is_dropped(line: str, warning: str) -> None:
    [entry] = ScopeImporter().from_list(line).entries

    assert entry.value == "*.exemple.com"
    assert entry.warning == warning


def test_burp_wildcard_warns_about_dropped_port_and_protocol() -> None:
    [entry] = import_burp(
        [{"protocol": "https", "host": r"^.*\.exemple\.com$", "port": "^443$", "file": "^/.*"}]
    )

    assert (entry.kind, entry.value) == (ScopeKind.WILDCARD, "*.exemple.com")
    assert entry.warning is not None
    assert "port 443 ignoré → périmètre élargi à tous les ports" in entry.warning
    assert "protocole https ignoré" in entry.warning


def test_burp_exact_host_keeps_its_restrictions_as_a_url() -> None:
    include = {"protocol": "https", "host": r"^app\.exemple\.com$", "port": "^8443$"}
    exclude = {**include, "file": "^/logout$"}
    entries = import_burp([{**include, "file": "^/api.*"}], [exclude])

    assert [(entry.value, entry.included, entry.warning) for entry in entries] == [
        ("https://app.exemple.com:8443/api", True, None),
        ("https://app.exemple.com:8443/logout", False, None),
    ]


def test_burp_exact_host_without_port_becomes_a_domain() -> None:
    [unrestricted, https_only] = import_burp(
        [{"host": r"^a\.exemple\.com$"}, {"host": r"^b\.exemple\.com$", "protocol": "https"}]
    )

    assert unrestricted == ScopeEntry(kind=ScopeKind.DOMAIN, value="a.exemple.com")
    assert https_only.kind is ScopeKind.DOMAIN
    assert https_only.warning is not None


def test_burp_simple_mode_uses_the_prefix() -> None:
    entries = import_burp(
        [
            {"prefix": "https://app.exemple.com/"},
            {"prefix": "exemple.org", "include_subdomains": True},
        ]
    )

    assert [entry.value for entry in entries] == [
        "https://app.exemple.com/",
        "exemple.org",
        "*.exemple.org",
    ]


def test_burp_disabled_rules_are_ignored() -> None:
    assert import_burp([{"enabled": False, "host": r"^exemple\.com$"}]) == []


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param({"host": ""}, id="tous-les-hosts"),
        pytest.param({"host": r"exemple\.com"}, id="regex-non-ancree"),
        pytest.param({"host": r"^(a|b)\.exemple\.com$"}, id="alternative"),
        pytest.param({"host": r"^exemple\.com$", "port": "^(80|443)$"}, id="plusieurs-ports"),
        pytest.param({"host": r"^exemple\.com$", "file": "^/api.*"}, id="chemin-sans-port"),
        pytest.param({"host": r"^.*\.exemple\.com$", "file": "^/api.*"}, id="wildcard-chemin"),
        pytest.param(
            {"host": r"^exemple\.com$", "port": "^443$", "file": "^/api$"}, id="chemin-exact-inclus"
        ),
        pytest.param({"prefix": "https://a.com", "include_subdomains": True}, id="prefixe-url"),
        pytest.param({"host": r"^exemple\.com$", "inconnu": 1}, id="champ-inconnu"),
    ],
)
def test_burp_rejects_rules_it_cannot_represent(rule: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="include n°1"):
        import_burp([rule])


def test_burp_rejects_a_config_without_scope() -> None:
    with pytest.raises(ValueError, match="target.scope"):
        ScopeImporter().from_burp_json({"proxy": {}})
