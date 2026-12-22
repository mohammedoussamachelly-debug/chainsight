"""EvidenceStore : coffre des échanges HTTP, en mémoire pour l'instant."""

from chainsight.state import TrafficRecord


class EvidenceStore:
    """Coffre en ajout seul : un record rangé n'est jamais remplacé ni supprimé."""

    def __init__(self) -> None:
        """Crée un coffre vide."""
        self._records: dict[str, TrafficRecord] = {}
        # Empreintes notées à l'ajout. Elles révèlent un record modifié PUIS rescellé,
        # que `integrity_ok()` seul jugerait valide.
        self._seals: dict[str, str] = {}

    def add(self, record: TrafficRecord) -> None:
        """Range un record intact, sous un id encore inconnu."""
        if record.id in self._records:
            raise ValueError(f"record déjà présent dans le coffre : {record.id}")
        if not record.integrity_ok():
            raise ValueError(f"record altéré, refusé par le coffre : {record.id}")
        self._records[record.id] = record
        self._seals[record.id] = record.sha256

    def get(self, ref: str) -> TrafficRecord | None:
        """Renvoie le record, ou None s'il est absent."""
        return self._records.get(ref)

    def verify_integrity(self, ref: str) -> bool:
        """Recalcule l'empreinte et la compare à celle notée à l'ajout."""
        record = self.get(ref)
        if record is None:
            return False
        return record.integrity_ok() and record.sha256 == self._seals[ref]
