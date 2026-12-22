"""RecordingProxy (stub) : enregistre les échanges HTTP dans le coffre.

Burp, ou le vrai proxy, se branchera ici. Pour l'instant, l'échange est fourni en entrée.
"""

from uuid import uuid4

from chainsight.evidence.evidence_store import EvidenceStore
from chainsight.state import HttpRequest, HttpResponse, TrafficRecord
from chainsight.state.models import normalize_host, split_url


class RecordingProxy:
    """Seul composant qui crée des TrafficRecord pendant une mission."""

    def __init__(self, store: EvidenceStore) -> None:
        """Reçoit le coffre où ranger les échanges."""
        self._store = store

    def record(self, request: HttpRequest, response: HttpResponse, host: str) -> TrafficRecord:
        """Scelle l'échange, le range et renvoie le record. Son `id` sert de référence."""
        host = normalize_host(host)
        if host != split_url(request.url).host:
            raise ValueError(f"le host {host!r} ne correspond pas à l'URL {request.url!r}")

        # L'empreinte SHA-256 est calculée par le modèle, à la création.
        record = TrafficRecord(
            id=f"traffic-{uuid4()}", host=host, request=request, response=response
        )
        self._store.add(record)
        return record
