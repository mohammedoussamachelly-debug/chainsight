"""Famille « injection » de la taxonomie : injections côté serveur.

Un fichier par famille de taxonomie (voir `state/taxonomy.py`), nommé d'après son slug.
Chaque détecteur reste une classe indépendante et déclare `family = "injection"`.
Si cette famille devient trop grosse, la transformer en sous-dossier `injection/`.

Pour l'instant : erreurs SQL exposées. Lecture seule, aucun payload n'est envoyé.
"""

from chainsight.detectors.base import DetectionContext, Detector
from chainsight.state import Lead, VulnClass

# Signatures d'erreurs SQL courantes (MySQL, PostgreSQL, SQLite, Oracle, SQL Server).
_SQL_ERROR_SIGNATURES = (
    "You have an error in your SQL syntax",
    "warning: mysqli",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query():",
    "unterminated quoted string at or near",
    "sqlite3.OperationalError",
    'near "',
    "ORA-00933",
    "ORA-01756",
    "SQLSTATE[",
)


class ErrorSqliDetector(Detector):
    """Détecte les injections SQL révélées par un message d'erreur de base de données.

    Le message vient du serveur, pas de la requête : le Judge le voit donc comme un
    effet distinct (et non un simple écho).
    """

    name = "error_sqli"
    family = "injection"
    vuln_classes = {VulnClass.SQLI}

    def detect(self, context: DetectionContext) -> list[Lead]:
        """Signale le premier message d'erreur SQL trouvé dans chaque réponse."""
        if not context.facts:
            return []

        leads: list[Lead] = []
        for record in context.traffic:
            quote = _first_sql_error(record.response.body)
            if quote is not None:
                leads.append(
                    self._make_lead(
                        context,
                        record,
                        vuln_class=VulnClass.SQLI,
                        title="Message d'erreur SQL exposé (injection possible)",
                        quotes=[quote],
                        impact="La base renvoie ses erreurs : requête probablement injectable",
                        locator="sql_error",
                    )
                )
        return leads


def _first_sql_error(body: str) -> str | None:
    """Renvoie le texte EXACT de la première signature trouvée, sinon None."""
    lowered = body.lower()
    for signature in _SQL_ERROR_SIGNATURES:
        index = lowered.find(signature.lower())
        if index >= 0:
            # On renvoie la sous-chaîne d'origine : la citation doit être verbatim.
            return body[index : index + len(signature)]
    return None
