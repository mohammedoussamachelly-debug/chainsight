"""Base commune des détecteurs : le contexte lu et la fabrique de pistes."""

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from chainsight.state import (
    Asset,
    Fact,
    Lead,
    PoeLevel,
    ReflectionContext,
    TrafficRecord,
    VulnClass,
)
from chainsight.state.models import split_url


@dataclass(frozen=True)
class DetectionContext:
    """Ce qu'un détecteur lit : un Asset, le Goal visé, des Facts et les échanges liés."""

    asset: Asset
    goal_id: str
    facts: tuple[Fact, ...]
    traffic: tuple[TrafficRecord, ...]


class Detector(ABC):
    """Détecteur abstrait. Chaque détecteur lit le contexte et renvoie des pistes."""

    name: str
    # Famille de taxonomie du détecteur (clé de DETECTOR_FAMILIES) = le fichier où il vit.
    family: str
    vuln_classes: set[VulnClass]

    @abstractmethod
    def detect(self, context: DetectionContext) -> list[Lead]:
        """Analyse le contexte et renvoie les pistes trouvées (éventuellement aucune)."""

    def _make_lead(
        self,
        context: DetectionContext,
        record: TrafficRecord,
        *,
        vuln_class: VulnClass,
        title: str,
        quotes: list[str],
        impact: str,
        locator: str,
        poe_level: PoeLevel = PoeLevel.HINT,
        reflection_context: ReflectionContext | None = None,
    ) -> Lead:
        """Fabrique une piste avec un id déterministe (pour la déduplication)."""
        return Lead(
            id=self._lead_id(context, record, vuln_class, locator),
            goal_id=context.goal_id,
            fact_ids=[fact.id for fact in context.facts],
            title=title,
            traffic_refs=[record.id],
            evidence_quotes=quotes,
            poe_level=poe_level,
            vuln_class=vuln_class,
            impact=impact,
            reflection_context=reflection_context,
        )

    @staticmethod
    def _lead_id(
        context: DetectionContext, record: TrafficRecord, vuln_class: VulnClass, locator: str
    ) -> str:
        """Identifiant stable : même faille, même endroit -> même id d'un tour à l'autre."""
        url = split_url(record.request.url)
        key = "|".join(
            [context.goal_id, vuln_class.value, record.request.method, url.host, url.path, locator]
        )
        digest = hashlib.sha1(key.encode()).hexdigest()[:10]
        return f"lead-{vuln_class.value}-{digest}"


def request_params(record: TrafficRecord) -> list[tuple[str, str]]:
    """Renvoie les paramètres de la requête : requête d'URL, puis corps de formulaire."""
    params = parse_qsl(urlsplit(record.request.url).query, keep_blank_values=True)
    if _is_form_encoded(record):
        params += parse_qsl(record.request.body, keep_blank_values=True)
    return params


def _is_form_encoded(record: TrafficRecord) -> bool:
    """Indique si le corps de la requête est un formulaire URL-encodé."""
    for name, value in record.request.headers:
        if name.lower() == "content-type":
            return "application/x-www-form-urlencoded" in value.lower()
    return False
