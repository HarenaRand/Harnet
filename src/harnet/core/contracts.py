"""Interfaces structurelles minimales pour les futurs adaptateurs."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from harnet.core.models import FlowKey, ObservationTime, ObservedPacket, ProcessInstance


class UnresolvedReason(StrEnum):
    NO_MATCH = "no_match"
    AMBIGUOUS = "ambiguous"
    PERMISSION_DENIED = "permission_denied"
    PROCESS_GONE = "process_gone"
    INCOMPLETE_IDENTITY = "incomplete_identity"


@dataclass(frozen=True, slots=True)
class Resolution:
    """Soit un propriétaire fiable, soit une raison d'absence d'attribution."""

    process: ProcessInstance | None = None
    reason: UnresolvedReason | None = None

    def __post_init__(self) -> None:
        if (self.process is None) == (self.reason is None):
            raise ValueError("Fournir soit un processus, soit une raison d'échec")


class PacketSource(Protocol):
    """Source initialisée par l'adaptateur ; close doit permettre un arrêt propre."""

    def read(self, timeout: float) -> ObservedPacket | None:
        """Attend au plus timeout secondes ; None signifie aucun paquet disponible.

        timeout doit être positif ou nul. Une erreur de collecte lève une exception.
        Une lecture sur une source fermée lève RuntimeError.
        """
        ...

    def close(self) -> None:
        """Libère les ressources ; des appels répétés sont sans effet."""
        ...


class ConnectionResolver(Protocol):
    def refresh(self, observed_at: ObservationTime) -> None:
        """Rafraîchit l'index des sockets ; le temps monotone pilote sa validité."""
        ...

    def resolve(self, flow: FlowKey, observed_at: ObservationTime) -> Resolution:
        """Retourne uniquement une attribution fiable, sans approximation."""
        ...


class Clock(Protocol):
    def now(self) -> ObservationTime:
        """Retourne l'heure UTC et une mesure monotone locale au processus."""
        ...
