"""Synthetic headers use documentation addresses; no captured user traffic."""

import random
import struct
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address

import pytest

from harnet.core.accounting import PacketAccounting
from harnet.core.capture import CapturedFrame
from harnet.core.decoder import (
    DecodeReason,
    DecodeStatus,
    InterfaceState,
    decode_frame,
)
from harnet.core.models import Direction, ObservationTime
from harnet.platform.linux.pcap import PcapSource

LOCAL_MAC = bytes.fromhex("020000000001")
REMOTE_MAC = bytes.fromhex("020000000002")
STATE = InterfaceState(
    "eth0", frozenset(map(ip_address, ["192.0.2.1", "2001:db8::1", "fe80::1"])), LOCAL_MAC, 7
)


def tcp(source=12345, destination=443, options=b"", payload=b""):
    return (
        struct.pack(
            "!HHIIBBHHH",
            source,
            destination,
            0,
            0,
            (5 + len(options) // 4) << 4,
            0x10,
            4096,
            0,
            0,
        )
        + options
        + payload
    )


def udp(source=12345, destination=53, payload=b""):
    return struct.pack("!HHHH", source, destination, 8 + len(payload), 0) + payload


def ip4(
    body=None, *, protocol=6, source="192.0.2.1", destination="198.51.100.2", flags=0, options=b""
):
    if body is None:
        body = tcp()
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45 + len(options) // 4,
            0,
            20 + len(options) + len(body),
            1,
            flags,
            64,
            protocol,
            0,
            ip_address(source).packed,
            ip_address(destination).packed,
        )
        + options
        + body
    )


def ip6(body=None, *, protocol=6, source="2001:db8::1", destination="2001:db8::2"):
    if body is None:
        body = tcp()
    return (
        struct.pack(
            "!IHBB16s16s",
            6 << 28,
            len(body),
            protocol,
            64,
            ip_address(source).packed,
            ip_address(destination).packed,
        )
        + body
    )


def ethernet(body, *, source=LOCAL_MAC, destination=REMOTE_MAC, tags=0):
    protocol = 0x86DD if body[0] >> 4 == 6 else 0x0800
    return destination + source + b"\x81\x00\x00\x01" * tags + struct.pack("!H", protocol) + body


def frame(data, *, kind=1, original=None, copied=None, interface="eth0"):
    return CapturedFrame(
        interface,
        kind,
        ObservationTime(datetime(2027, 1, 1, tzinfo=UTC), 100),
        len(data) if original is None else original,
        len(data),
        data if copied is None else data[:copied],
    )


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("protocol", [6, 17])
def test_tcp_udp_endpoints_and_original_ip_length(version, protocol):
    body = tcp(payload=bytes(500)) if protocol == 6 else udp(payload=bytes(500))
    packet = (ip4 if version == 4 else ip6)(body, protocol=protocol)
    raw = frame(ethernet(packet), copied=100)
    result = decode_frame(raw, STATE)
    assert result.status == DecodeStatus.DECODED
    assert result.packet.flow.protocol == protocol
    assert result.packet.flow.family == version
    assert result.packet.flow.local.port == 12345
    assert result.ip_bytes == len(packet)
    assert result.direction == Direction.OUTBOUND
    assert result.ip_bytes > len(raw.data)


def test_reverse_direction_reuses_flow_key():
    outgoing = decode_frame(frame(ethernet(ip4())), STATE)
    incoming = decode_frame(
        frame(
            ethernet(
                ip4(tcp(443, 12345), source="198.51.100.2", destination="192.0.2.1"),
                source=REMOTE_MAC,
                destination=LOCAL_MAC,
            )
        ),
        STATE,
    )
    assert incoming.direction == Direction.INBOUND
    assert incoming.packet.flow == outgoing.packet.flow


def test_accounting_keeps_inbound_and_outbound_separate():
    accounting = PacketAccounting("eth0")
    accounting.consume(frame(ethernet(ip4())), STATE)
    accounting.consume(
        frame(
            ethernet(
                ip4(
                    tcp(443, 12345, payload=bytes(10)),
                    source="198.51.100.2",
                    destination="192.0.2.1",
                ),
                source=REMOTE_MAC,
                destination=LOCAL_MAC,
            )
        ),
        STATE,
    )
    assert accounting.snapshot()["total_ip"] == {
        "bytes_in": 50,
        "bytes_out": 40,
        "packets_in": 1,
        "packets_out": 1,
    }


@pytest.mark.parametrize("tags", [0, 1, 2])
def test_vlan_bytes_and_ethernet_padding_are_not_counted(tags):
    packet = ip4(udp(), protocol=17)
    result = decode_frame(frame(ethernet(packet, tags=tags) + bytes(30)), STATE)
    assert result.status == DecodeStatus.DECODED
    assert result.ip_bytes == 28


def test_vlan_depth_and_unknown_link_are_explicit():
    assert decode_frame(frame(ethernet(ip4(), tags=3)), STATE).reason == DecodeReason.VLAN_DEPTH
    result = decode_frame(frame(bytes(30), kind=999), STATE)
    assert result.reason == DecodeReason.UNSUPPORTED_LINK
    assert result.ip_bytes == 0


@pytest.mark.parametrize("kind", [12, 101, 228])
def test_raw_ipv4_direction_from_addresses(kind):
    result = decode_frame(frame(ip4(), kind=kind), STATE)
    assert result.direction == Direction.OUTBOUND
    assert result.ip_bytes == 40


@pytest.mark.parametrize("kind", [12, 101, 229])
def test_raw_ipv6_direction_from_addresses(kind):
    result = decode_frame(frame(ip6(), kind=kind), STATE)
    assert result.direction == Direction.OUTBOUND
    assert result.ip_bytes == 60


@pytest.mark.parametrize("kind", [113, 276])
@pytest.mark.parametrize(
    "ptype, expected",
    [
        (0, Direction.INBOUND),
        (1, Direction.INBOUND),
        (2, Direction.INBOUND),
        (3, None),
        (4, Direction.OUTBOUND),
    ],
)
def test_cooked_packet_type_determines_direction(kind, ptype, expected):
    if kind == 113:
        header = struct.pack("!HHH8sH", ptype, 1, 6, REMOTE_MAC, 0x0800)
    else:
        header = struct.pack("!HHIHBB8s", 0x0800, 0, 7, 1, ptype, 6, REMOTE_MAC)
    result = decode_frame(frame(header + ip4(), kind=kind), STATE)
    assert result.direction == expected
    assert result.ip_bytes == 40
    assert (result.packet is None) == (expected is None)


def test_sll2_wrong_interface_is_not_assigned():
    header = struct.pack("!HHIHBB8s", 0x0800, 0, 8, 1, 0, 6, REMOTE_MAC)
    assert decode_frame(frame(header + ip4(), kind=276), STATE).reason == (
        DecodeReason.INTERFACE_MISMATCH
    )


@pytest.mark.parametrize("kind", [113, 276])
def test_cooked_non_ip_encapsulation_is_not_misread(kind):
    if kind == 113:
        header = struct.pack("!HHH8sH", 0, 803, 6, REMOTE_MAC, 0x0800)
    else:
        header = struct.pack("!HHIHBB8s", 0x0800, 0, 7, 803, 0, 6, REMOTE_MAC)
    result = decode_frame(frame(header + ip4(), kind=kind), STATE)
    assert result.reason == DecodeReason.UNSUPPORTED_LINK
    assert result.ip_bytes == 0


def test_ipv4_broadcast_is_incoming_via_ethernet_metadata():
    packet = ip4(udp(), protocol=17, source="198.51.100.2", destination="192.0.2.255")
    result = decode_frame(
        frame(ethernet(packet, source=REMOTE_MAC, destination=b"\xff" * 6)), STATE
    )
    assert result.direction == Direction.INBOUND


def test_malformed_byte_sequences_never_escape_as_parser_exceptions():
    rng = random.Random(2027)
    templates = [ethernet(ip4()), ethernet(ip6()), ethernet(ip4(udp(), protocol=17))]
    for _ in range(500):
        data = bytearray(rng.choice(templates))
        for _ in range(rng.randrange(1, 5)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        original = len(data)
        cut = rng.randrange(len(data) + 1)
        result = decode_frame(frame(bytes(data[:cut]), original=original), STATE)
        assert 0 <= result.ip_bytes <= original
        if result.packet is not None:
            assert result.direction is not None
            assert result.packet.ip_bytes == result.ip_bytes


def test_ipv4_options_and_tcp_options_are_headers():
    packet = ip4(tcp(options=bytes(12)), options=bytes(8))
    result = decode_frame(frame(ethernet(packet)), STATE)
    assert result.status == DecodeStatus.DECODED
    assert result.ip_bytes == 60


@pytest.mark.parametrize(
    "protocol, extension",
    [
        (0, bytes([6, 0]) + bytes(6)),
        (43, bytes([6, 0]) + bytes(6)),
        (60, bytes([6, 0]) + bytes(6)),
        (51, bytes([6, 1]) + bytes(10)),
        (44, bytes([6, 0]) + bytes(6)),
    ],
)
def test_ipv6_extension_headers_and_atomic_fragment(protocol, extension):
    packet = ip6(extension + tcp(), protocol=protocol)
    result = decode_frame(frame(ethernet(packet)), STATE)
    assert result.status == DecodeStatus.DECODED
    assert result.ip_bytes == len(packet)


def test_ipv6_extension_chain_and_limit():
    extensions = bytes([43, 0]) + bytes(6) + bytes([60, 0]) + bytes(6)
    extensions += bytes([17, 0]) + bytes(6)
    result = decode_frame(frame(ethernet(ip6(extensions + udp(), protocol=0))), STATE)
    assert result.status == DecodeStatus.DECODED
    assert result.packet.flow.protocol == 17
    chain = (bytes([60, 0]) + bytes(6)) * 16 + bytes([6, 0]) + bytes(6) + tcp()
    result = decode_frame(frame(ethernet(ip6(chain, protocol=60))), STATE)
    assert result.reason == DecodeReason.EXTENSION_LIMIT
    assert result.ip_bytes > 0


@pytest.mark.parametrize("flags", [0x2000, 1, 0x2001])
def test_ipv4_fragments_count_once_without_inventing_ports(flags):
    packet = ip4(bytes(24), flags=flags)
    result = decode_frame(frame(ethernet(packet)), STATE)
    assert result.reason == DecodeReason.FRAGMENTED
    assert result.packet is None
    assert result.ip_bytes == 44


@pytest.mark.parametrize("flags", [1, 8, 9])
def test_ipv6_fragments_keep_length_without_reassembly(flags):
    fragment = struct.pack("!BBHI", 17, 0, flags, 123)
    packet = ip6(fragment + bytes(24), protocol=44)
    result = decode_frame(frame(ethernet(packet)), STATE)
    assert result.reason == DecodeReason.FRAGMENTED
    assert result.ip_bytes == 72
    assert result.packet is None


@pytest.mark.parametrize("cut", [0, 5, 13, 14, 25, 33])
def test_truncated_link_or_ip_header_has_no_fabricated_byte_count(cut):
    raw = ethernet(ip4())
    result = decode_frame(frame(raw[:cut], original=len(raw)), STATE)
    assert result.status == DecodeStatus.TRUNCATED
    assert result.ip_bytes == 0


@pytest.mark.parametrize("cut", [34, 35, 40, 53])
def test_truncated_tcp_header_keeps_valid_ip_count(cut):
    raw = ethernet(ip4())
    result = decode_frame(frame(raw[:cut], original=len(raw)), STATE)
    assert result.status == DecodeStatus.TRUNCATED
    assert result.ip_bytes == 40
    assert result.packet is None


def test_truncated_ipv6_extension_keeps_valid_ip_count():
    packet = ethernet(ip6(bytes([6, 0]) + bytes(6) + tcp(), protocol=0))
    result = decode_frame(frame(packet, copied=56), STATE)
    assert result.status == DecodeStatus.TRUNCATED
    assert result.ip_bytes == 68


@pytest.mark.parametrize("offset,value", [(0, 0x44), (0, 0x65), (2, 0xFF), (3, 10)])
def test_bad_ipv4_version_or_length_is_not_counted(offset, value):
    packet = bytearray(ip4())
    packet[offset] = value
    result = decode_frame(frame(ethernet(bytes(packet))), STATE)
    # Version nibble 6 makes ethernet helper select IPv6; it still fails bounds.
    assert result.status == DecodeStatus.MALFORMED
    assert result.ip_bytes == 0


def test_malformed_tcp_and_udp_keep_valid_base_ip_count():
    bad_tcp = bytearray(tcp())
    bad_tcp[12] = 0x40
    bad_udp = struct.pack("!HHHH", 1, 2, 99, 0)
    for protocol, body in [(6, bytes(bad_tcp)), (17, bad_udp)]:
        result = decode_frame(frame(ethernet(ip4(body, protocol=protocol))), STATE)
        assert result.status == DecodeStatus.MALFORMED
        assert result.ip_bytes == 20 + len(body)


def test_malformed_extension_length_cannot_read_ethernet_padding():
    packet = ip6(bytes([6, 10]) + bytes(6), protocol=0)
    result = decode_frame(frame(ethernet(packet) + bytes(200)), STATE)
    assert result.status == DecodeStatus.MALFORMED
    assert result.ip_bytes == 48


@pytest.mark.parametrize("protocol", [1, 47, 50, 58, 59, 253])
def test_unsupported_transport_is_visible_in_ip_totals(protocol):
    result = decode_frame(frame(ethernet(ip6(bytes(8), protocol=protocol))), STATE)
    assert result.reason == DecodeReason.UNSUPPORTED_TRANSPORT
    assert result.ip_bytes == 48


def test_jumbogram_is_explicitly_unsupported_without_fake_40_byte_total():
    packet = bytearray(ip6(bytes([6, 0]) + bytes(6) + tcp(), protocol=0))
    packet[4:6] = b"\0\0"
    result = decode_frame(frame(ethernet(bytes(packet))), STATE)
    assert result.reason == DecodeReason.IPV6_JUMBOGRAM
    assert result.ip_bytes == 0


@pytest.mark.parametrize("version", [4, 6])
def test_multicast_incoming_and_outgoing(version):
    destination = "224.0.0.251" if version == 4 else "ff02::fb"
    builder = ip4 if version == 4 else ip6
    packet = builder(udp(), protocol=17, destination=destination)
    result = decode_frame(frame(ethernet(packet, destination=bytes.fromhex("3333000000fb"))), STATE)
    assert result.direction == Direction.OUTBOUND
    packet = builder(
        udp(),
        protocol=17,
        source="198.51.100.2" if version == 4 else "2001:db8::2",
        destination=destination,
    )
    result = decode_frame(
        frame(ethernet(packet, source=REMOTE_MAC, destination=bytes.fromhex("3333000000fb"))), STATE
    )
    assert result.direction == Direction.INBOUND


def test_ipv6_link_local_and_outgoing_unspecified_source_use_mac():
    packet = ip6(udp(), protocol=17, source="fe80::1", destination="fe80::2")
    assert decode_frame(frame(packet, kind=101), STATE).direction == Direction.OUTBOUND
    packet = ip6(udp(), protocol=17, source="::", destination="ff02::1")
    assert decode_frame(frame(ethernet(packet)), STATE).direction == Direction.OUTBOUND


def test_unknown_direction_never_guesses_a_flow():
    result = decode_frame(frame(ip4(source="203.0.113.1"), kind=101), STATE)
    assert result.reason == DecodeReason.UNKNOWN_DIRECTION
    assert result.ip_bytes == 40
    assert result.packet is None
    assert result.direction is None


def test_unavailable_interface_keeps_ip_bytes_without_stale_direction():
    result = decode_frame(frame(ethernet(ip4())), InterfaceState("eth0", available=False))
    assert result.reason == DecodeReason.INTERFACE_UNAVAILABLE
    assert result.direction is None
    assert result.ip_bytes == 40


def test_loopback_and_wrong_interface_are_excluded():
    assert (
        decode_frame(frame(ip4(), kind=101, interface="lo"), STATE).reason == DecodeReason.LOOPBACK
    )
    assert (
        decode_frame(frame(ethernet(ip4(source="127.0.0.1"))), STATE).reason
        == DecodeReason.LOOPBACK
    )
    assert decode_frame(frame(ip4(), kind=101), replace(STATE, interface="eth1")).reason == (
        DecodeReason.INTERFACE_MISMATCH
    )


def test_accounting_counts_each_observation_and_retransmission_once():
    accounting = PacketAccounting("eth0")
    packet = frame(ethernet(ip4()))
    # Identical bytes are two observations, e.g. a retransmission, not deduplicated.
    accounting.consume(packet, STATE)
    accounting.consume(packet, STATE)
    accounting.consume(frame(ethernet(ip4(bytes(24), flags=0x2000))), STATE)
    accounting.consume(frame(ethernet(ip4(bytes(8), protocol=1))), STATE)
    accounting.consume(frame(bytes(5)), STATE)
    accounting.consume(frame(ip4(source="203.0.113.1"), kind=101), STATE)
    summary = accounting.snapshot()
    assert summary["frames"] == sum(summary["statuses"].values()) == 6
    assert summary["total_ip"]["bytes_out"] == 80 + 44 + 28
    assert summary["total_ip"]["packets_out"] == 4
    assert summary["flow_ip"]["bytes_out"] == 80  # Subset, not added to the total.
    assert summary["direction_unknown_bytes"] == 40
    assert summary["unmeasured_frames"] == 1
    with pytest.raises(ValueError):
        accounting.consume(replace(packet, interface="eth1"), STATE)
    assert accounting.snapshot()["frames"] == 6


def test_real_pcap_to_decoding_and_accounting(tmp_path):
    packets = [
        ethernet(ip4()),
        ethernet(ip6(udp(), protocol=17)),
        ethernet(ip4(bytes(24), flags=1)),
    ]
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for packet in packets:
        data += struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet
    path = tmp_path / "synthetic-accounting.pcap"
    path.write_bytes(data)
    accounting = PacketAccounting("offline")
    with PcapSource.offline_file(path) as source:
        for _ in packets:
            accounting.consume(source.read(0), replace(STATE, interface="offline"))
        with pytest.raises(EOFError):
            source.read(0)
    summary = accounting.snapshot()
    assert summary["total_ip"]["bytes_out"] == 40 + 48 + 44
    assert summary["flow_ip"]["bytes_out"] == 40 + 48
    assert summary["reasons"]["fragmented"] == 1
