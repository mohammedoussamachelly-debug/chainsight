"""EngagementGate : décide si une action respecte le niveau autorisé par l'opérateur.

Logique pure : le gate rend une décision, il n'exécute rien. Tout est refusé par défaut.

Ordre des contrôles, le premier refus arrêtant tout :
1. action destructive (toujours refusée, quelle que soit la policy) ;
2. niveau de preuve exigé par le type d'action ;
3. conditions propres à l'exfiltration ;
4. EgressProxy, pour toutes les actions restantes ;
5. type d'action non prévu : refusé.

Limite : le gate se fie au `kind` déclaré. Il ne détecte pas une action mal étiquetée.
"""

from dataclasses import dataclass

from chainsight.guardrails.egress_proxy import EgressProxy
from chainsight.state import Action, ActionKind, DataScope, EngagementPolicy, Mission, PocLevel
from chainsight.state.models import normalize_host

# Actions permises dès le niveau `safe`.
_SAFE_KINDS = frozenset({ActionKind.IDENTIFY, ActionKind.PROBE})

# Actions qui exigent le niveau `proof_of_impact`.
_IMPACT_KINDS = frozenset({ActionKind.EXFILTRATION, ActionKind.OTHER})


@dataclass(frozen=True)
class Decision:
    """Résultat d'un contrôle, avec sa raison."""

    allowed: bool
    reason: str
    must_report: bool  # à faire figurer dans le rapport, que l'action soit permise ou refusée


class EngagementGate:
    """Applique l'EngagementPolicy de la mission à une action envisagée."""

    def allows(self, action: Action, mission: Mission, egress_proxy: EgressProxy) -> Decision:
        """Autorise ou refuse une action, et indique si elle doit être signalée."""
        refusal = self._find_refusal(action, mission.policy, egress_proxy)
        return Decision(
            allowed=refusal is None,
            reason=refusal or f"action autorisée : {action.kind} → {action.target_host}",
            # Seules les actions bénignes échappent au rapport : un type imprévu y figure donc.
            must_report=action.kind not in _SAFE_KINDS,
        )

    def _find_refusal(
        self, action: Action, policy: EngagementPolicy, egress_proxy: EgressProxy
    ) -> str | None:
        """Renvoie la raison du premier refus, ou None si tous les contrôles passent."""
        # Ce contrôle précède la lecture de la policy : aucun réglage ne peut le lever.
        if action.kind is ActionKind.DESTRUCTIVE:
            return "action destructive : toujours refusée"

        if action.kind in _IMPACT_KINDS:
            if not policy.approved_by_operator:
                return "policy non approuvée par l'opérateur : niveau safe appliqué"
            if policy.poc_level is not PocLevel.PROOF_OF_IMPACT:
                return f"{action.kind} exige le niveau proof_of_impact"
            if action.kind is ActionKind.EXFILTRATION:
                refusal = self._find_exfiltration_refusal(action, policy)
                if refusal:
                    return refusal
        elif action.kind not in _SAFE_KINDS:
            return f"type d'action non prévu : {action.kind}"

        # Même un simple `whoami` doit viser une cible du périmètre.
        # Avec l'URL, les règles de scope portant sur un chemin ou un port s'appliquent aussi.
        if action.url is None:
            egress = egress_proxy.check(action.target_host)
        else:
            egress = egress_proxy.check_url(action.url)
        return None if egress.allowed else f"egress refusé : {egress.reason}"

    def _find_exfiltration_refusal(self, action: Action, policy: EngagementPolicy) -> str | None:
        """Contrôle l'accord de l'opérateur, le collecteur et l'origine des données."""
        if not policy.allow_exfiltration:
            return "exfiltration non autorisée par la policy"
        try:
            collector = normalize_host(action.target_host)
        except ValueError as error:
            return str(error)
        if collector not in policy.collector_hosts:
            return f"collecteur non déclaré : {collector}"
        if policy.tester_data_only and action.data_scope is not DataScope.TESTER:
            return "seules les données du testeur peuvent être exfiltrées"
        return None
