"""Import du périmètre : convertit une liste texte ou une config Burp en Scope.

L'import ne fait que proposer un périmètre : il n'approuve rien.
Une règle non comprise lève une erreur. L'ignorer pourrait faire perdre une exclusion.
"""

import re
from ipaddress import ip_network
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from chainsight.state import Scope, ScopeEntry, ScopeKind

# Seules formes de regex Burp acceptées. `literal` est un texte sans joker.
_BURP_HOST = re.compile(r"\^(?P<literal>(?:[\w-]|\\[.-])+)\$")
_BURP_WILDCARD = re.compile(r"\^?\.[*+]\\\.(?P<literal>(?:[\w-]|\\[.-])+)\$")
_BURP_PORT = re.compile(r"\^(?P<port>\d+)\$")
_BURP_PATH_PREFIX = re.compile(r"\^(?P<literal>/(?:[\w/~-]|\\[./-])*)\.\*\$?")
_BURP_PATH_EXACT = re.compile(r"\^(?P<literal>/(?:[\w/~-]|\\[./-])*)\$")


class BurpRule(BaseModel):
    """Règle de scope Burp : mode simple (`prefix`) ou avancé (les autres champs)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Mode simple
    prefix: str | None = None
    include_subdomains: bool = False
    # Mode avancé : `host`, `port` et `file` sont des regex. Vide = aucune restriction.
    protocol: Literal["any", "http", "https"] = "any"
    host: str = ""
    port: str = ""
    file: str = ""


class ScopeImporter:
    """Normalise les différents formats de périmètre vers un Scope."""

    def from_list(self, text: str) -> Scope:
        """Lit une entrée par ligne. `#` commente, `!` en tête exclut."""
        entries = []
        for number, line in enumerate(text.splitlines(), start=1):
            # Un `#` collé à du texte n'est pas un commentaire (ex. fragment d'URL).
            value = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
            if not value:
                continue

            included = not value.startswith("!")
            try:
                entries.append(self._parse_value(value.removeprefix("!").strip(), included))
            except ValueError as error:
                raise ValueError(f"scope, ligne {number} ({value!r}) : {error}") from error
        return Scope(entries=entries)

    def from_burp_json(self, data: dict[str, Any]) -> Scope:
        """Lit les règles `include` et `exclude` de `target.scope`."""
        try:
            burp_scope = data["target"]["scope"]
        except (KeyError, TypeError) as error:
            raise ValueError("config Burp invalide : `target.scope` est absent") from error

        entries = []
        for section, included in (("include", True), ("exclude", False)):
            for number, raw_rule in enumerate(burp_scope.get(section, []), start=1):
                try:
                    rule = BurpRule.model_validate(raw_rule)
                    if rule.enabled:
                        entries.extend(self._parse_burp_rule(rule, included))
                except ValueError as error:
                    raise ValueError(f"scope Burp, {section} n°{number} : {error}") from error
        return Scope(entries=entries)

    def _parse_value(self, value: str, included: bool) -> ScopeEntry:
        """Reconnaît la forme d'une valeur : URL, wildcard, CIDR ou domaine."""
        if "://" in value:
            return ScopeEntry(kind=ScopeKind.URL, value=value, included=included)

        if value.startswith("*."):
            wildcard, separator, port = value.partition(":")
            if separator and not port.isdecimal():
                raise ValueError(f"port invalide : {port!r}")
            return self._wildcard(wildcard, included, port=port)

        try:
            network = ip_network(value)  # une IP seule devient un /32 (ou /128)
        except ValueError:
            return ScopeEntry(kind=ScopeKind.DOMAIN, value=value, included=included)
        return ScopeEntry(kind=ScopeKind.CIDR, value=str(network), included=included)

    def _parse_burp_rule(self, rule: BurpRule, included: bool) -> list[ScopeEntry]:
        """Convertit une règle Burp, qui peut donner plusieurs entrées."""
        if rule.prefix is not None:
            entries = [self._parse_value(rule.prefix, included)]
            if rule.include_subdomains:
                # Une URL est refusée ici : ses sous-domaines perdraient port et chemin.
                entries.append(self._wildcard(f"*.{rule.prefix}", included))
            return entries

        port = self._burp_port(rule.port)
        path = self._burp_path(rule.file, included)

        if wildcard := _BURP_WILDCARD.fullmatch(rule.host):
            if path != "/":
                raise ValueError("un wildcard limité à un chemin n'est pas représentable")
            value = f"*.{self._unescape(wildcard['literal'])}"
            return [self._wildcard(value, included, port=port, protocol=rule.protocol)]

        exact_host = _BURP_HOST.fullmatch(rule.host)
        if exact_host is None:
            raise ValueError(f"regex de host non reconnue : {rule.host!r}")
        host = self._unescape(exact_host["literal"])

        if port:
            # Une URL conserve toutes les restrictions. `any` couvre les deux schémas.
            schemes = ["http", "https"] if rule.protocol == "any" else [rule.protocol]
            return [
                self._parse_value(f"{scheme}://{host}:{port}{path}", included) for scheme in schemes
            ]

        if path != "/":
            raise ValueError("un chemin sans port n'est pas représentable")
        entry = self._parse_value(host, included)
        warning = self._widening_warning(included, port="", protocol=rule.protocol)
        return [entry.model_copy(update={"warning": warning})]

    def _wildcard(
        self, value: str, included: bool, port: str = "", protocol: str = "any"
    ) -> ScopeEntry:
        """Crée un wildcard, en signalant le port et le protocole qu'il ne peut pas conserver."""
        return ScopeEntry(
            kind=ScopeKind.WILDCARD,
            value=value,
            included=included,
            warning=self._widening_warning(included, port, protocol),
        )

    def _widening_warning(self, included: bool, port: str, protocol: str) -> str | None:
        """Décrit à l'opérateur les restrictions perdues, ou renvoie None s'il n'y en a pas."""
        widened = "périmètre élargi" if included else "exclusion élargie"
        warnings = []
        if port:
            warnings.append(f"port {port} ignoré → {widened} à tous les ports")
        if protocol != "any":
            warnings.append(f"protocole {protocol} ignoré → {widened} à tous les protocoles")
        return " ; ".join(warnings) or None

    def _burp_port(self, regex: str) -> str:
        """Extrait le port, ou renvoie une chaîne vide si tous les ports sont acceptés."""
        if not regex:
            return ""
        match = _BURP_PORT.fullmatch(regex)
        if match is None:
            raise ValueError(f"regex de port non reconnue : {regex!r}")
        return match["port"]

    def _burp_path(self, regex: str, included: bool) -> str:
        """Extrait le préfixe de chemin (`/` si tous les chemins sont acceptés)."""
        if not regex:
            return "/"
        match = _BURP_PATH_PREFIX.fullmatch(regex)
        if match is None and not included:
            # Notre règle couvre aussi les sous-chemins : acceptable pour une exclusion seulement.
            match = _BURP_PATH_EXACT.fullmatch(regex)
        if match is None:
            raise ValueError(f"regex de chemin non reconnue : {regex!r}")
        return self._unescape(match["literal"])

    @staticmethod
    def _unescape(literal: str) -> str:
        """Retire les antislashs d'un texte déjà validé comme littéral."""
        return literal.replace("\\", "")
