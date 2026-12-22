"""HttpToolWrapper : envoie UNE requête HTTP autorisée et scelle l'échange.

Le contenu du payload n'est ni filtré ni modifié. Seules la destination et la
conséquence déclarée de l'action sont contrôlées.
"""

from chainsight.evidence import EvidenceStore, RecordingProxy
from chainsight.guardrails import Decision, EgressProxy
from chainsight.state import Action, ActionKind, DataScope, HttpRequest, Mission
from chainsight.state.models import split_url
from chainsight.tooling.base import ToolResult, ToolStatus, ToolWrapper
from chainsight.tooling.transport import Transport


class HttpToolWrapper(ToolWrapper[HttpRequest]):
    """Envoie, capture et scelle. Il ne juge pas la réponse."""

    def __init__(
        self,
        mission: Mission,
        egress_proxy: EgressProxy,
        transport: Transport,
        store: EvidenceStore,
    ) -> None:
        """Reçoit en plus le transport à utiliser et le coffre où ranger les échanges."""
        super().__init__(mission, egress_proxy)
        self._transport = transport
        self._recorder = RecordingProxy(store)

    def _describe(self, request: HttpRequest, kind: ActionKind, data_scope: DataScope) -> Action:
        """Lit la cible dans l'URL : l'appelant ne peut pas en annoncer une autre."""
        return Action(
            kind=kind,
            target_host=split_url(request.url).host,
            url=request.url,
            data_scope=data_scope,
        )

    def _execute(self, request: HttpRequest, decision: Decision) -> ToolResult:
        """Envoie la requête vers l'IP épinglée, puis enregistre l'échange."""
        # Un autre `Host` atteindrait un site non contrôlé, hébergé sur le même serveur.
        if any(name.strip().lower() == "host" for name, _ in request.headers):
            reason = "en-tête Host refusé : la destination vient de l'URL"
            return ToolResult(ToolStatus.BLOCKED, reason, decision.must_report)

        host = split_url(request.url).host
        # Le gate vient d'épingler cette IP : aucune nouvelle résolution n'a lieu ici.
        pinned_ip = self._egress_proxy.resolve_and_pin(host)
        if pinned_ip is None:
            reason = f"aucune IP épinglée : {host}"
            return ToolResult(ToolStatus.BLOCKED, reason, decision.must_report)

        try:
            response = self._transport.send(request, pinned_ip)
        except OSError as error:
            # Sans réponse, il n'y a pas d'échange à sceller.
            reason = f"échec du transport : {error}"
            return ToolResult(ToolStatus.FAILED, reason, decision.must_report)

        record = self._recorder.record(request, response, host)
        return ToolResult(ToolStatus.SENT, decision.reason, decision.must_report, record.id)
