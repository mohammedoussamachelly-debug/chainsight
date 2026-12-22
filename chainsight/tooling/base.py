"""ToolWrapper : base commune des outils. Aucun outil ne s'exécute sans l'accord du gate."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum

from chainsight.guardrails import Decision, EgressProxy, EngagementGate
from chainsight.state import Action, ActionKind, DataScope, Mission


class ToolStatus(StrEnum):
    """Issue d'un appel d'outil."""

    SENT = "sent"  # envoyé, et enregistré dans le coffre
    BLOCKED = "blocked"  # refusé : rien n'est parti
    FAILED = "failed"  # envoi tenté, mais aucune réponse à enregistrer


@dataclass(frozen=True)
class ToolResult:
    """Compte rendu d'un appel. Il ne dit jamais si une faille est prouvée : c'est au Judge."""

    status: ToolStatus
    reason: str
    must_report: bool  # repris de la décision du gate
    traffic_ref: str | None = None  # id du TrafficRecord, seulement si `sent`


class ToolWrapper[RequestT](ABC):
    """Fait passer chaque requête par le gate avant de laisser l'outil l'exécuter."""

    def __init__(self, mission: Mission, egress_proxy: EgressProxy) -> None:
        """Reçoit la mission, dont la policy s'applique, et le proxy qui borne les cibles."""
        self._mission = mission
        self._egress_proxy = egress_proxy
        self._gate = EngagementGate()

    def run(
        self,
        request: RequestT,
        kind: ActionKind,
        data_scope: DataScope = DataScope.THIRD_PARTY,
    ) -> ToolResult:
        """Point d'entrée unique : demande l'accord du gate, puis exécute.

        `kind` décrit la CONSÉQUENCE de la requête, pas l'agressivité de son payload :
        une injection qui confirme une faille sans rien altérer est un `probe`.
        """
        action = self._describe(request, kind, data_scope)
        decision = self._gate.allows(action, self._mission, self._egress_proxy)
        if not decision.allowed:
            return ToolResult(ToolStatus.BLOCKED, decision.reason, decision.must_report)
        return self._execute(request, decision)

    @abstractmethod
    def _describe(self, request: RequestT, kind: ActionKind, data_scope: DataScope) -> Action:
        """Décrit la requête au gate. La cible doit être lue dans la requête elle-même."""

    @abstractmethod
    def _execute(self, request: RequestT, decision: Decision) -> ToolResult:
        """Exécute une requête déjà autorisée. À n'appeler que depuis `run`."""
