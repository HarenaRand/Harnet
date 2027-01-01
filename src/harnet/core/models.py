"""Contrats de données : octets IP observés, sans contenu applicatif."""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from ipaddress import IPv4Address, IPv6Address

type IPAddress = IPv4Address | IPv6Address


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Un horodatage doit être accompagné de son fuseau horaire")
    return value.astimezone(UTC)


class IPFamily(IntEnum):
    IPV4 = 4
    IPV6 = 6


class TransportProtocol(IntEnum):
    TCP = 6
    UDP = 17


class Direction(StrEnum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"


@dataclass(frozen=True, slots=True)
class Endpoint:
    address: IPAddress
    port: int

    def __post_init__(self) -> None:
        if not isinstance(self.address, IPv4Address | IPv6Address):
            raise TypeError("L'adresse doit être un objet IPv4Address ou IPv6Address")
        if not 0 <= self.port <= 65535:
            raise ValueError("Port hors limites")


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Extrémités orientées local/distant, identiques dans les deux sens."""

    interface: str
    family: IPFamily
    protocol: TransportProtocol
    local: Endpoint
    remote: Endpoint

    def __post_init__(self) -> None:
        if not self.interface.strip():
            raise ValueError("Une interface est nécessaire")
        if not isinstance(self.family, IPFamily):
            raise TypeError("Famille IP invalide")
        if not isinstance(self.protocol, TransportProtocol):
            raise TypeError("Protocole de transport invalide")
        if self.local.address.version != self.family or self.remote.address.version != self.family:
            raise ValueError("Les adresses doivent appartenir à la famille du flux")


@dataclass(frozen=True, slots=True)
class ObservationTime:
    """UTC pour l'export ; monotonic_ns pour durées et expirations locales."""

    utc: datetime
    monotonic_ns: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "utc", _utc(self.utc))
        if self.monotonic_ns < 0:
            raise ValueError("Le temps monotone doit être positif ou nul")


@dataclass(frozen=True, slots=True)
class ObservedPacket:
    flow: FlowKey
    direction: Direction
    observed_at: ObservationTime
    ip_bytes: int

    def __post_init__(self) -> None:
        if not isinstance(self.direction, Direction):
            raise TypeError("Sens du trafic invalide")
        if self.ip_bytes <= 0:
            raise ValueError("Un paquet doit contenir un nombre positif d'octets IP")


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    pid: int
    started_at: datetime

    def __post_init__(self) -> None:
        if self.pid <= 0:
            raise ValueError("Le PID doit être strictement positif")
        object.__setattr__(self, "started_at", _utc(self.started_at))


@dataclass(frozen=True, slots=True)
class ProcessInstance:
    identity: ProcessIdentity
    name: str | None = None
    executable_path: str | None = None


@dataclass(frozen=True, slots=True)
class Application:
    id: str
    display_name: str
    executable_path: str | None = None


UNKNOWN_APPLICATION = Application(id="unknown", display_name="Applications inconnues")


@dataclass(frozen=True, slots=True)
class TrafficCounter:
    """Instantané de compteurs, sans durée ni calcul de débit implicite."""

    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0

    def __post_init__(self) -> None:
        if min(self.bytes_in, self.bytes_out, self.packets_in, self.packets_out) < 0:
            raise ValueError("Les compteurs ne peuvent pas être négatifs")
