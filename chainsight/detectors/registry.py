"""Registre des détecteurs : enregistre, liste et exécute les détecteurs."""

from chainsight.detectors.base import DetectionContext, Detector
from chainsight.detectors.client_side import ReflectionDetector
from chainsight.detectors.injection import ErrorSqliDetector
from chainsight.state import Lead


class DetectorRegistry:
    """Collection extensible de détecteurs. `dispatch` agrège et déduplique leurs pistes."""

    def __init__(self) -> None:
        """Crée un registre vide."""
        self._detectors: list[Detector] = []

    def register(self, detector: Detector) -> Detector:
        """Ajoute un détecteur et le renvoie (pratique en décorateur)."""
        self._detectors.append(detector)
        return detector

    @property
    def detectors(self) -> list[Detector]:
        """Copie de la liste des détecteurs enregistrés."""
        return list(self._detectors)

    def dispatch(self, context: DetectionContext) -> list[Lead]:
        """Exécute tous les détecteurs et fusionne les pistes par id."""
        best_by_id: dict[str, Lead] = {}
        for detector in self._detectors:
            for lead in detector.detect(context):
                current = best_by_id.get(lead.id)
                # Sur un doublon, on garde la piste au niveau de preuve le plus élevé.
                if current is None or lead.poe_level > current.poe_level:
                    best_by_id[lead.id] = lead
        return list(best_by_id.values())


def default_registry() -> DetectorRegistry:
    """Registre par défaut : les deux détecteurs d'exemple read-only."""
    registry = DetectorRegistry()
    registry.register(ReflectionDetector())
    registry.register(ErrorSqliDetector())
    return registry
