"""Transport : ce qui envoie réellement une requête. Il est injecté, comme le DNS.

Seul un stub existe pour l'instant : aucun socket n'est ouvert.
"""

from typing import Protocol

from chainsight.state import HttpRequest, HttpResponse


class Transport(Protocol):
    """Contrat que tout transport doit respecter."""

    def send(self, request: HttpRequest, pinned_ip: str) -> HttpResponse:
        """Envoie une seule requête et renvoie la réponse. Lève OSError en cas d'échec.

        La connexion doit viser `pinned_ip`, sans nouvelle résolution DNS, et ne suivre
        aucune redirection : la nouvelle cible n'aurait pas été contrôlée.
        """
        ...


class StubTransport:
    """Transport factice : renvoie toujours la même réponse et note ce qu'il a reçu."""

    def __init__(self, response: HttpResponse) -> None:
        """Reçoit la réponse à renvoyer."""
        self._response = response
        self.sent: list[tuple[HttpRequest, str]] = []  # (requête, IP visée)

    def send(self, request: HttpRequest, pinned_ip: str) -> HttpResponse:
        """Note l'appel et renvoie la réponse prévue."""
        self.sent.append((request, pinned_ip))
        return self._response
