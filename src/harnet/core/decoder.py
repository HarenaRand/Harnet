"""Bounded header-only decoding. No reassembly, payload parsing or checksum checks."""

from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address

from harnet.core.capture import CapturedFrame
from harnet.core.models import (
    Direction,
    Endpoint,
    FlowKey,
    IPAddress,
    IPFamily,
    ObservedPacket,
    TransportProtocol,
)

SUPPORTED_LINK_TYPES = frozenset({1, 12, 101, 113, 228, 229, 276})


class DecodeStatus(StrEnum):
    DECODED = "decoded"
    UNRESOLVED = "unresolved"
    OUT_OF_SCOPE = "out_of_scope"
    MALFORMED = "malformed"
    TRUNCATED = "truncated"


class DecodeReason(StrEnum):
    OK = "ok"
    UNSUPPORTED_LINK = "unsupported_link"
    UNSUPPORTED_NETWORK = "unsupported_network"
    VLAN_DEPTH = "vlan_depth_exceeded"
    UNSUPPORTED_TRANSPORT = "unsupported_transport"
    IPV6_JUMBOGRAM = "unsupported_ipv6_jumbogram"
    EXTENSION_LIMIT = "ipv6_extension_limit"
    FRAGMENTED = "fragmented"
    TRUNCATED_HEADER = "truncated_header"
    MALFORMED_HEADER = "malformed_header"
    UNKNOWN_DIRECTION = "unknown_direction"
    INTERFACE_UNAVAILABLE = "interface_unavailable"
    INTERFACE_MISMATCH = "interface_mismatch"
    LOOPBACK = "loopback_excluded"


@dataclass(frozen=True, slots=True)
class InterfaceState:
    interface: str
    addresses: frozenset[IPAddress] = frozenset()
    mac: bytes | None = None
    index: int | None = None
    available: bool = True


@dataclass(frozen=True, slots=True)
class DecodeResult:
    status: DecodeStatus
    reason: DecodeReason
    ip_bytes: int = 0
    direction: Direction | None = None
    packet: ObservedPacket | None = None


class _Failure(Exception):
    def __init__(self, status: DecodeStatus, reason: DecodeReason):
        self.status = status
        self.reason = reason


def _malformed() -> None:
    raise _Failure(DecodeStatus.MALFORMED, DecodeReason.MALFORMED_HEADER)


def _need(data: bytes, offset: int, size: int, end: int) -> None:
    if offset + size > end:
        _malformed()
    if offset + size > len(data):
        raise _Failure(DecodeStatus.TRUNCATED, DecodeReason.TRUNCATED_HEADER)


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


@dataclass(frozen=True, slots=True)
class _Link:
    offset: int
    ethertype: int
    source_mac: bytes | None = None
    destination_mac: bytes | None = None
    packet_type: int | None = None
    index: int | None = None


def _link(frame: CapturedFrame) -> _Link:
    data, end, kind = frame.data, frame.original_length, frame.link_type
    if kind not in SUPPORTED_LINK_TYPES:
        raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.UNSUPPORTED_LINK)
    if kind == 1:
        _need(data, 0, 14, end)
        offset, ethertype = 14, _u16(data, 12)
        for _ in range(2):
            if ethertype not in {0x8100, 0x88A8, 0x9100}:
                break
            _need(data, offset, 4, end)
            ethertype = _u16(data, offset + 2)
            offset += 4
        if ethertype in {0x8100, 0x88A8, 0x9100}:
            raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.VLAN_DEPTH)
        return _Link(offset, ethertype, data[6:12], data[:6])
    if kind == 113:
        _need(data, 0, 16, end)
        if _u16(data, 2) in {770, 803, 824}:
            raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.UNSUPPORTED_LINK)
        if _u16(data, 0) > 4:
            _malformed()
        return _Link(16, _u16(data, 14), packet_type=_u16(data, 0))
    if kind == 276:
        _need(data, 0, 20, end)
        if _u16(data, 8) in {770, 803, 824}:
            raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.UNSUPPORTED_LINK)
        if _u16(data, 2) != 0 or data[10] > 4:
            _malformed()
        return _Link(20, _u16(data, 0), packet_type=data[10], index=int.from_bytes(data[4:8]))
    _need(data, 0, 1, end)
    ethertype = {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4, 0)
    if kind == 228:
        ethertype = 0x0800
    elif kind == 229:
        ethertype = 0x86DD
    return _Link(0, ethertype)


@dataclass(frozen=True, slots=True)
class _Network:
    source: IPAddress
    destination: IPAddress
    family: IPFamily
    start: int
    transport: int
    end: int
    protocol: int
    fragmented: bool = False


def _network(frame: CapturedFrame, link: _Link) -> _Network:
    data, start = frame.data, link.offset
    if link.ethertype == 0x0800:
        _need(data, start, 20, frame.original_length)
        ihl = (data[start] & 15) * 4
        total = _u16(data, start + 2)
        flags = _u16(data, start + 6)
        if data[start] >> 4 != 4 or ihl < 20 or total < ihl:
            _malformed()
        if start + total > frame.original_length or flags & 0x8000:
            _malformed()
        fragmented = bool(flags & 0x3FFF)
        if (fragmented and flags & 0x4000) or (flags & 0x2000 and (total - ihl) % 8):
            _malformed()
        if fragmented and total == ihl:
            _malformed()
        return _Network(
            IPv4Address(data[start + 12 : start + 16]),
            IPv4Address(data[start + 16 : start + 20]),
            IPFamily.IPV4,
            start,
            start + ihl,
            start + total,
            data[start + 9],
            fragmented,
        )
    if link.ethertype == 0x86DD:
        _need(data, start, 40, frame.original_length)
        if data[start] >> 4 != 6:
            _malformed()
        payload = _u16(data, start + 4)
        if payload == 0 and data[start + 6] == 0:
            raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.IPV6_JUMBOGRAM)
        if start + 40 + payload > frame.original_length:
            _malformed()
        return _Network(
            IPv6Address(data[start + 8 : start + 24]),
            IPv6Address(data[start + 24 : start + 40]),
            IPFamily.IPV6,
            start,
            start + 40,
            start + 40 + payload,
            data[start + 6],
        )
    raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.UNSUPPORTED_NETWORK)


def _direction(net: _Network, link: _Link, state: InterfaceState) -> Direction | None:
    if not state.available:
        return None
    if link.packet_type is not None:
        if link.packet_type == 4:
            return Direction.OUTBOUND
        if link.packet_type in {0, 1, 2}:
            return Direction.INBOUND
        return None  # PACKET_OTHERHOST is not assumed to be our traffic.
    if state.mac is not None:
        if link.source_mac == state.mac:
            return Direction.OUTBOUND
        if link.destination_mac == state.mac:
            return Direction.INBOUND
    source_local = net.source in state.addresses
    destination_local = net.destination in state.addresses
    if source_local != destination_local:
        return Direction.OUTBOUND if source_local else Direction.INBOUND
    if state.mac is not None and link.destination_mac and link.destination_mac[0] & 1:
        return Direction.INBOUND
    return None


def _transport(frame: CapturedFrame, net: _Network) -> tuple[TransportProtocol, int, int]:
    data, offset, proto = frame.data, net.transport, net.protocol
    _need(data, net.start, offset - net.start, net.end)
    if net.fragmented:
        raise _Failure(DecodeStatus.UNRESOLVED, DecodeReason.FRAGMENTED)
    seen_fragment = False
    if net.family == IPFamily.IPV6:
        for _ in range(16):
            if proto not in {0, 43, 44, 51, 60}:
                break
            _need(data, offset, 2, net.end)
            next_header = data[offset]
            if proto == 44:
                _need(data, offset, 8, net.end)
                bits = _u16(data, offset + 2)
                if seen_fragment or data[offset + 1] != 0 or bits & 6:
                    _malformed()
                seen_fragment = True
                if bits & 1 and (net.end - offset - 8) % 8:
                    _malformed()
                if bits & 0xFFF9 and net.end == offset + 8:
                    _malformed()
                if bits & 0xFFF9:
                    raise _Failure(DecodeStatus.UNRESOLVED, DecodeReason.FRAGMENTED)
                length = 8  # Atomic fragment: the complete transport header follows.
            elif proto == 51:
                length = (data[offset + 1] + 2) * 4
                if length < 12:
                    _malformed()
            else:
                if proto == 0 and offset != net.start + 40:
                    _malformed()
                length = (data[offset + 1] + 1) * 8
            _need(data, offset, length, net.end)
            offset += length
            proto = next_header
        else:
            if proto in {0, 43, 44, 51, 60}:
                raise _Failure(DecodeStatus.UNRESOLVED, DecodeReason.EXTENSION_LIMIT)
    if proto == 6:
        _need(data, offset, 20, net.end)
        size = (data[offset + 12] >> 4) * 4
        if size < 20:
            _malformed()
        _need(data, offset, size, net.end)
    elif proto == 17:
        _need(data, offset, 8, net.end)
        size = _u16(data, offset + 4)
        if size < 8 or size > net.end - offset:
            _malformed()
    else:
        raise _Failure(DecodeStatus.OUT_OF_SCOPE, DecodeReason.UNSUPPORTED_TRANSPORT)
    return TransportProtocol(proto), _u16(data, offset), _u16(data, offset + 2)


def decode_frame(frame: CapturedFrame, state: InterfaceState) -> DecodeResult:
    """Decode once; ip_bytes is retained after a validated base IP header.

    All validated IP bytes are visible even if transport decoding is unavailable.
    A missing direction never fabricates a local/remote endpoint or an application.
    """
    if frame.interface == "lo":
        return DecodeResult(DecodeStatus.OUT_OF_SCOPE, DecodeReason.LOOPBACK)
    if frame.interface != state.interface:
        return DecodeResult(DecodeStatus.UNRESOLVED, DecodeReason.INTERFACE_MISMATCH)
    ip_bytes, direction = 0, None
    try:
        link = _link(frame)
        if link.index is not None and state.index is not None and link.index != state.index:
            return DecodeResult(DecodeStatus.UNRESOLVED, DecodeReason.INTERFACE_MISMATCH)
        net = _network(frame, link)
        if net.source.is_loopback or net.destination.is_loopback:
            return DecodeResult(DecodeStatus.OUT_OF_SCOPE, DecodeReason.LOOPBACK)
        ip_bytes = net.end - net.start
        direction = _direction(net, link, state)
        proto, source_port, destination_port = _transport(frame, net)
        if direction is None:
            reason = (
                DecodeReason.UNKNOWN_DIRECTION
                if state.available
                else DecodeReason.INTERFACE_UNAVAILABLE
            )
            return DecodeResult(DecodeStatus.UNRESOLVED, reason, ip_bytes)
        source = Endpoint(net.source, source_port)
        destination = Endpoint(net.destination, destination_port)
        local, remote = (
            (source, destination) if direction == Direction.OUTBOUND else (destination, source)
        )
        packet = ObservedPacket(
            FlowKey(frame.interface, net.family, proto, local, remote),
            direction,
            frame.observed_at,
            ip_bytes,
        )
        return DecodeResult(DecodeStatus.DECODED, DecodeReason.OK, ip_bytes, direction, packet)
    except _Failure as exc:
        return DecodeResult(exc.status, exc.reason, ip_bytes, direction)
