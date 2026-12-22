"""Judge : porte de validation adversariale, 100 % déterministe (aucun LLM).

Le Judge cherche à rejeter chaque Finding. Il l'accepte seulement si les 5 axes passent.
"""

import html
import json
import re
from collections.abc import Callable
from urllib.parse import unquote, unquote_plus

from chainsight.guardrails.scope_gate import ScopeGate
from chainsight.state import (
    AxisResult,
    Finding,
    Goal,
    PoeLevel,
    ReflectionContext,
    TrafficRecord,
    Verdict,
    VulnClass,
)
from chainsight.state.models import EvidenceSource

# Caractères permettant à un payload de sortir du contexte où il est réfléchi.
BREAKOUT_CHARACTERS = {
    ReflectionContext.HTML: "<",
    ReflectionContext.ATTRIBUTE: "\"'",
    ReflectionContext.JS: "\"'`<",
}

# Nombre d'encodages imbriqués que l'on sait retirer (ex. double encodage d'URL).
_MAX_DECODING_ROUNDS = 3


class Judge:
    """Évalue un Finding à partir du coffre et du périmètre, jamais sur parole."""

    def evaluate(self, finding: Finding, store: EvidenceSource, scope_gate: ScopeGate) -> Verdict:
        """Évalue tous les axes, même après un échec, pour donner toutes les raisons."""
        records = [record for ref in finding.traffic_refs if (record := store.get(ref))]
        axes = [
            self._check_evidence_sealed(finding, store),
            self._check_in_scope(records, scope_gate),
            self._check_effect_not_mere_echo(finding, records),
            self._check_impact_declared(finding),
            self._check_reproducible(records),
        ]

        failures = [f"{axis.name} ({axis.reason})" for axis in axes if not axis.passed]
        if failures:
            reason = f"rejeté par le Judge : {' ; '.join(failures)}"
        else:
            reason = "accepté par le Judge : tous les axes passent"
        return Verdict(accepted=not failures, axes=axes, reason=reason)

    def is_goal_proven(self, goal: Goal, store: EvidenceSource, scope_gate: ScopeGate) -> bool:
        """Réévalue la preuve du Goal. `Finding.verdict` est ignoré : il n'est qu'informatif.

        Un Goal n'est prouvé que par une exploitation confirmée (poe_level >= 3) : un
        simple indice (niveau 1) peut être accepté comme Finding, mais ne prouve rien.
        """
        if goal.proof is None or goal.proof.poe_level < PoeLevel.CONFIRMED:
            return False
        return self.evaluate(goal.proof, store, scope_gate).accepted

    def _check_evidence_sealed(self, finding: Finding, store: EvidenceSource) -> AxisResult:
        """Axe a : citations présentes dans des réponses dont le sceau est intact."""
        passed = finding.is_verified(store)
        reason = "citations retrouvées, sceaux intacts" if passed else "citation ou sceau invalide"
        return AxisResult(name="evidence_sealed", passed=passed, reason=reason)

    def _check_in_scope(self, records: list[TrafficRecord], scope_gate: ScopeGate) -> AxisResult:
        """Axe b : toutes les URL réellement contactées sont dans le périmètre approuvé."""
        name = "in_scope"
        if not records:
            return AxisResult(name=name, passed=False, reason="aucun échange à contrôler")

        urls = [record.request.url for record in records]
        refused = [url for url in urls if not scope_gate.is_allowed(url)]
        if refused:
            reason = f"hors du périmètre approuvé : {', '.join(refused)}"
            return AxisResult(name=name, passed=False, reason=reason)
        return AxisResult(name=name, passed=True, reason="échanges dans le périmètre approuvé")

    def _check_effect_not_mere_echo(
        self, finding: Finding, records: list[TrafficRecord]
    ) -> AxisResult:
        """Axe c : la réponse montre un effet, et pas seulement le payload renvoyé.

        TODO: validation différentielle. Un écho entouré de texte (« Résultats pour :
        <payload> ») ou accompagné d'une citation banale (« Server: nginx ») passe encore
        cet axe. Il faudra comparer la réponse à une réponse témoin, obtenue sans payload.
        """
        name = "effect_not_mere_echo"
        if not records or not finding.evidence_quotes:
            return AxisResult(name=name, passed=False, reason="aucune citation à examiner")

        if not all(_is_echo(quote, records) for quote in finding.evidence_quotes):
            return AxisResult(name=name, passed=True, reason="effet distinct du payload envoyé")

        # Tout est en écho : seule une réflexion exploitable peut encore être acceptée.
        if finding.vuln_class is not VulnClass.REFLECTED_XSS:
            return AxisResult(name=name, passed=False, reason="simple écho du payload")
        if finding.reflection_context is None:
            return AxisResult(name=name, passed=False, reason="contexte de réflexion absent")

        context = finding.reflection_context
        if any(_can_break_out(quote, context, records) for quote in finding.evidence_quotes):
            return AxisResult(name=name, passed=True, reason=f"réflexion active ({context})")
        reason = f"aucun caractère non échappé ne permet de sortir du contexte {context}"
        return AxisResult(name=name, passed=False, reason=reason)

    def _check_impact_declared(self, finding: Finding) -> AxisResult:
        """Axe d : un impact est décrit et le niveau de preuve n'est pas nul."""
        name = "impact_declared"
        if not finding.impact.strip():
            return AxisResult(name=name, passed=False, reason="impact non décrit")
        if finding.poe_level < PoeLevel.HINT:
            return AxisResult(name=name, passed=False, reason="niveau de preuve nul")
        return AxisResult(name=name, passed=True, reason="impact décrit")

    def _check_reproducible(self, records: list[TrafficRecord]) -> AxisResult:
        """Axe e : au moins un échange du coffre permettrait de rejouer l'attaque.

        TODO: rejeu réel. L'axe vérifie seulement qu'un échange est disponible. Il faudra
        renvoyer la requête et retrouver le même effet.
        """
        passed = bool(records)
        reason = "échange disponible dans le coffre" if passed else "aucun échange dans le coffre"
        return AxisResult(name="reproducible", passed=passed, reason=reason)


def _is_echo(quote: str, records: list[TrafficRecord]) -> bool:
    """Indique si la citation figure dans une des requêtes, même encodée autrement."""
    quote_forms = _decoded_forms(quote)
    for record in records:
        request = record.request
        header_lines = [f"{name}: {value}" for name, value in request.headers]
        for part in [request.url, request.body, *header_lines]:
            if any(
                quote_form in form for form in _decoded_forms(part) for quote_form in quote_forms
            ):
                return True
    return False


def _can_break_out(quote: str, context: ReflectionContext, records: list[TrafficRecord]) -> bool:
    """Indique si la citation, telle que renvoyée dans le corps, sort de son contexte."""
    bodies = [record.response.body for record in records]
    if context is ReflectionContext.JS:
        # Dans une chaîne JS, `\"` est neutralisé. On masque donc les séquences échappées,
        # aussi dans le corps : la citation a pu être coupée juste après l'antislash.
        quote = _mask_js_escapes(quote)
        bodies = [_mask_js_escapes(body) for body in bodies]

    has_breakout = any(character in quote for character in BREAKOUT_CHARACTERS[context])
    return has_breakout and any(quote in body for body in bodies)


def _mask_js_escapes(text: str) -> str:
    """Remplace chaque antislash et le caractère qu'il neutralise par un marqueur."""
    # Les supprimer rapprocherait leurs voisins : `"\";x` deviendrait `";x`, faussement actif.
    return re.sub(r"\\.", "\0", text, flags=re.DOTALL)


def _decode_json_escapes(text: str) -> str:
    r"""Décode les séquences JSON, comme `\u003c` ou `\"`."""
    # Les `\uXXXX` consécutifs sont décodés ensemble : un emoji en utilise deux.
    pattern = r'(?:\\u[0-9a-fA-F]{4})+|\\["\\/bfnrt]'
    return re.sub(pattern, lambda match: json.loads(f'"{match[0]}"'), text)


_DECODERS: list[Callable[[str], str]] = [
    unquote,
    unquote_plus,  # dans un formulaire, `+` représente une espace
    html.unescape,
    _decode_json_escapes,
]


def _decoded_forms(text: str) -> set[str]:
    """Renvoie le texte et toutes ses formes décodées (URL, HTML, JSON)."""
    forms = {text}
    newest = {text}
    for _ in range(_MAX_DECODING_ROUNDS):
        newest = {decode(form) for form in newest for decode in _DECODERS} - forms
        forms |= newest
    return forms
