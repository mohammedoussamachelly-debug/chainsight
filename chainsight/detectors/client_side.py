"""Famille « client_side » de la taxonomie : vulnérabilités côté navigateur.

Un fichier par famille de taxonomie (voir `state/taxonomy.py`), nommé d'après son slug.
Chaque détecteur reste une classe indépendante et déclare `family = "client_side"`.
Si cette famille devient trop grosse, la transformer en sous-dossier `client_side/`.

Pour l'instant : réflexion de paramètres (XSS réfléchi). Lecture seule, rien n'est envoyé.
"""

from chainsight.detectors.base import DetectionContext, Detector, request_params
from chainsight.state import Lead, ReflectionContext, TrafficRecord, VulnClass

# En dessous de cette longueur, une valeur réfléchie est trop banale pour être un signal.
_MIN_VALUE_LENGTH = 4


class ReflectionDetector(Detector):
    """Détecte les réflexions de paramètres (piste de XSS réfléchi).

    Une réflexion inerte produit quand même une piste ; c'est le Judge qui tranchera
    si elle est exploitable (présence d'un caractère de sortie de contexte).
    """

    name = "reflection"
    family = "client_side"
    vuln_classes = {VulnClass.REFLECTED_XSS}

    def detect(self, context: DetectionContext) -> list[Lead]:
        """Signale chaque paramètre dont la valeur réapparaît dans le corps de la réponse."""
        if not context.facts:
            return []  # sans Fact, impossible de rattacher une piste

        leads: list[Lead] = []
        for record in context.traffic:
            body = record.response.body
            for name, value in request_params(record):
                if len(value) >= _MIN_VALUE_LENGTH and value in body:
                    leads.append(self._reflection_lead(context, record, name, value, body))
        return leads

    def _reflection_lead(
        self, context: DetectionContext, record: TrafficRecord, name: str, value: str, body: str
    ) -> Lead:
        """Construit la piste de réflexion, avec le contexte HTML déduit du corps."""
        return self._make_lead(
            context,
            record,
            vuln_class=VulnClass.REFLECTED_XSS,
            title=f"Réflexion du paramètre {name} (XSS possible)",
            quotes=[value],
            impact="Valeur contrôlée par le client renvoyée sans échappement apparent",
            locator=name,
            reflection_context=_guess_context(body, value),
        )


def _guess_context(body: str, value: str) -> ReflectionContext:
    """Déduit simplement où la valeur est réfléchie : script, attribut ou HTML."""
    before = body[: body.find(value)]

    # Dans un bloc <script> encore ouvert ?
    if before.rfind("<script") > before.rfind("</script>"):
        return ReflectionContext.JS

    # Dans une balise encore ouverte (après un `<` sans `>` refermant) ?
    last_open, last_close = before.rfind("<"), before.rfind(">")
    if last_open > last_close:
        tag = before[last_open:]
        if '="' in tag or "='" in tag:
            return ReflectionContext.ATTRIBUTE

    return ReflectionContext.HTML
