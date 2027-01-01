"""Exercise the real libpcap filter with synthetic packets, without capture rights."""

import socket
import struct
import threading
import time
from types import SimpleNamespace

import libpcap
import pytest

from harnet.core.capture import CaptureStats
from harnet.platform.linux import pcap
from harnet.platform.linux.pcap import (
    CaptureConfig,
    CaptureError,
    CapturePermissionError,
    InterfaceNotFoundError,
    PcapSource,
)


def ipv4(protocol=6, fragment=0):
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        fragment,
        64,
        protocol,
        0,
        socket.inet_aton("192.0.2.1"),
        socket.inet_aton("198.51.100.2"),
    ) + bytes(20)


def ipv6(next_header=6, tail=bytes(20)):
    return (
        struct.pack(
            "!IHBB16s16s",
            6 << 28,
            len(tail),
            next_header,
            64,
            socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
            socket.inet_pton(socket.AF_INET6, "2001:db8::2"),
        )
        + tail
    )


def ethernet(body, ethertype=0x0800, tags=0):
    header = bytes.fromhex("020000000001020000000002")
    for _ in range(tags):
        header += struct.pack("!HH", 0x8100, 1)
    return header + struct.pack("!H", ethertype) + body


def write_pcap(path, records, link_type=1):
    """Locally generated fixtures only: (captured bytes, original frame length)."""
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type)
    for packet, original in records:
        data += struct.pack("<IIII", 1798761600, 123456, len(packet), original) + packet
    path.write_bytes(data)
    return path


@pytest.mark.parametrize(
    "packet",
    [
        ethernet(ipv4()),
        ethernet(ipv4(protocol=17)),
        ethernet(ipv4(fragment=0x2000)),
        ethernet(ipv4(fragment=1)),
        ethernet(ipv6(), 0x86DD),
        ethernet(ipv6(next_header=17), 0x86DD),
        ethernet(ipv6(next_header=0, tail=bytes([6, 0]) + bytes(26)), 0x86DD),
        ethernet(ipv6(next_header=44, tail=bytes([17, 0, 0, 9]) + bytes(24)), 0x86DD),
        ethernet(ipv4(), tags=1),
        ethernet(ipv4(), tags=2),
        ethernet(ipv6(next_header=44), 0x86DD, tags=1),
    ],
)
def test_real_bpf_keeps_ip_fragments_extensions_and_vlans(tmp_path, packet):
    path = write_pcap(tmp_path / "synthetic.pcap", [(packet, len(packet))])
    with PcapSource.offline_file(path) as source:
        frame = source.read(0)
        assert frame.data == packet
        assert frame.link_type == 1
        assert frame.original_length == len(packet)
        assert frame.observed_at.utc.microsecond == 123456
        assert source.stats() == CaptureStats()
        with pytest.raises(EOFError):
            source.read(0)
    source.close()
    assert source.stats() == CaptureStats()
    with pytest.raises(RuntimeError, match="closed"):
        source.read(0)


def test_real_bpf_excludes_arp(tmp_path):
    packet = ethernet(bytes(28), 0x0806)
    with PcapSource.offline_file(write_pcap(tmp_path / "arp.pcap", [(packet, len(packet))])) as src:
        with pytest.raises(EOFError):
            src.read(0)


def test_truncation_preserves_original_and_captured_lengths(tmp_path):
    packet = ethernet(ipv4())
    path = write_pcap(tmp_path / "short.pcap", [(packet[:30], 1500)])
    with PcapSource.offline_file(path) as src:
        frame = src.read(0)
        assert frame.original_length == 1500
        assert frame.captured_length == 30
        assert len(frame.data) == 30
        assert frame.truncated
        assert "data=" not in repr(frame)


def test_offline_copy_limit_does_not_change_pcap_metadata(tmp_path):
    packet = ethernet(ipv4()) + bytes(500)
    path = write_pcap(tmp_path / "large.pcap", [(packet, len(packet))])
    with PcapSource.offline_file(path, copy_limit=64) as src:
        frame = src.read(0)
        assert len(frame.data) == 64
        assert frame.captured_length == len(packet)
        assert not frame.truncated


def test_corrupt_file_reports_capture_error(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"not a pcap")
    with pytest.raises(CaptureError, match="Cannot open PCAP"):
        PcapSource.offline_file(path)


def test_packet_bytes_remain_valid_after_next_read(tmp_path):
    first = ethernet(ipv4())
    second = ethernet(ipv6(), 0x86DD)
    path = write_pcap(tmp_path / "two.pcap", [(first, len(first)), (second, len(second))])
    with PcapSource.offline_file(path) as src:
        a, b = src.read(0), src.read(0)
        assert a.data == first
        assert b.data == second


def test_raw_ip_link_uses_ip_filter(tmp_path):
    packet = ipv6(next_header=44)
    path = write_pcap(tmp_path / "raw.pcap", [(packet, len(packet))], link_type=101)
    with PcapSource.offline_file(path) as src:
        assert src.read(0).data == packet


def fake_live(monkeypatch, *, activation=0):
    calls = []

    def record(name, result=0):
        def method(*args):
            calls.append((name, args))
            return result

        return method

    def stats(handle, pointer):
        pointer._obj.ps_recv = 20
        pointer._obj.ps_drop = 3
        pointer._obj.ps_ifdrop = 1
        return 0

    api = SimpleNamespace(
        PCAP_ERRBUF_SIZE=256,
        PCAP_NETMASK_UNKNOWN=0xFFFFFFFF,
        PCAP_ERROR_PERM_DENIED=-8,
        PCAP_ERROR_NO_SUCH_DEVICE=-5,
        bpf_program=libpcap.bpf_program,
        pkthdr=libpcap.pkthdr,
        stat=libpcap.stat,
        create=record("create", object()),
        activate=record("activate", activation),
        set_snaplen=record("snaplen"),
        set_promisc=record("promisc"),
        set_timeout=record("timeout"),
        set_buffer_size=record("buffer"),
        setnonblock=record("nonblock"),
        datalink=record("datalink", 1),
        compile=record("compile"),
        setfilter=record("setfilter"),
        freecode=record("freecode"),
        close=record("close"),
        next_ex=lambda *args: 0,
        stats=stats,
        geterr=lambda handle: b"test error",
    )
    monkeypatch.setattr(pcap, "_binding", lambda: api)
    monkeypatch.setattr(pcap.socket, "if_nametoindex", lambda name: 1)
    return api, calls


def test_live_configuration_and_final_statistics(monkeypatch):
    _, calls = fake_live(monkeypatch)
    src = PcapSource.live(CaptureConfig("test0", snaplen=128))
    values = dict(calls)
    assert values["snaplen"][1] == 128
    assert values["promisc"][1] == 0
    assert values["nonblock"][1] == 1
    assert values["compile"][2].decode() == pcap.ETHERNET_FILTER
    assert src.read(0.02) is None
    src.close()
    src.close()
    assert src.stats() == CaptureStats(20, 3, 1)
    assert sum(name == "close" for name, _ in calls) == 1


@pytest.mark.parametrize(
    ("status", "error"),
    [(-8, CapturePermissionError), (-5, InterfaceNotFoundError), (-1, CaptureError)],
)
def test_activation_failure_releases_handle(monkeypatch, status, error):
    _, calls = fake_live(monkeypatch, activation=status)
    with pytest.raises(error):
        PcapSource.live(CaptureConfig("test0"))
    assert sum(name == "close" for name, _ in calls) == 1


def test_filter_failure_frees_program_and_handle(monkeypatch):
    api, calls = fake_live(monkeypatch)
    api.setfilter = lambda *args: -1
    with pytest.raises(CaptureError, match="install capture filter"):
        PcapSource.live(CaptureConfig("test0"))
    assert [name for name, _ in calls][-2:] == ["freecode", "close"]


def test_close_interrupts_idle_read(monkeypatch):
    fake_live(monkeypatch)
    src = PcapSource.live(CaptureConfig("test0"))
    finished = threading.Event()

    def reader():
        with pytest.raises(RuntimeError, match="closed"):
            src.read(10)
        finished.set()

    thread = threading.Thread(target=reader)
    thread.start()
    src.close()
    thread.join(1)
    assert finished.is_set()


def test_missing_interface_fails_before_loading_binding(monkeypatch):
    def absent(name):
        raise OSError("missing")

    monkeypatch.setattr(pcap.socket, "if_nametoindex", absent)
    with pytest.raises(InterfaceNotFoundError):
        PcapSource.live(CaptureConfig("missing0"))


@pytest.mark.parametrize("interface", ["", "any", "lo", "bad\x00name"])
def test_reject_implicit_or_loopback_capture(interface):
    with pytest.raises(ValueError):
        CaptureConfig(interface)


@pytest.mark.parametrize("timeout", [-1, float("nan"), float("inf")])
def test_invalid_read_timeout(monkeypatch, timeout):
    fake_live(monkeypatch)
    with PcapSource.live(CaptureConfig("test0")) as src:
        with pytest.raises(ValueError):
            src.read(timeout)


def test_idle_timeout_is_bounded(monkeypatch):
    fake_live(monkeypatch)
    with PcapSource.live(CaptureConfig("test0")) as src:
        start = time.monotonic()
        assert src.read(0.02) is None
        assert time.monotonic() - start < 0.5
