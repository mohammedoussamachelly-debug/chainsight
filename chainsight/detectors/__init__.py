"""Détecteurs enfichables : lisent des échanges déjà capturés et signalent des pistes.

Les détecteurs sont des classes ordinaires (PAS des nœuds LangGraph). Le nœud `hunting`
leur passe un `DetectionContext` et agrège les `Lead` produits via le `DetectorRegistry`.
Ils n'envoient aucune requête : l'envoi actif viendra avec les wrappers d'outils.
"""

from chainsight.detectors.base import DetectionContext, Detector
from chainsight.detectors.client_side import ReflectionDetector
from chainsight.detectors.injection import ErrorSqliDetector
from chainsight.detectors.registry import DetectorRegistry, default_registry

__all__ = [
    "DetectionContext",
    "Detector",
    "DetectorRegistry",
    "ErrorSqliDetector",
    "ReflectionDetector",
    "default_registry",
]
