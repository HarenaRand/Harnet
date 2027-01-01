import socket
from ipaddress import ip_address
from types import SimpleNamespace

import pytest

from harnet.core.decoder import InterfaceState
from harnet.platform.linux import interfaces


def test_read_interface_includes_ipv4_ipv6_scope_and_mac(monkeypatch):
    monkeypatch.setattr(interfaces.socket, "if_nametoindex", lambda name: 7)
    monkeypatch.setattr(
        interfaces.psutil,
        "net_if_addrs",
        lambda: {
            "eth0": [
                SimpleNamespace(family=socket.AF_INET, address="192.0.2.1"),
                SimpleNamespace(family=socket.AF_INET6, address="fe80::1%eth0"),
                SimpleNamespace(family=interfaces.psutil.AF_LINK, address="02:00:00:00:00:01"),
            ]
        },
    )
    state = interfaces.read_interface("eth0")
    assert state.index == 7
    assert state.mac == bytes.fromhex("020000000001")
    assert state.addresses == frozenset(map(ip_address, ["192.0.2.1", "fe80::1"]))


def test_missing_interface_is_unavailable(monkeypatch):
    def missing(name):
        raise OSError("removed")

    monkeypatch.setattr(interfaces.socket, "if_nametoindex", missing)
    assert not interfaces.read_interface("eth0").available


def test_address_changes_are_not_applied_to_older_queued_observations(monkeypatch):
    now = [0]
    current = [InterfaceState("eth0", frozenset({ip_address("192.0.2.1")}))]
    reads = []

    def reader(name):
        reads.append(name)
        return current[0]

    monkeypatch.setattr(interfaces.time, "monotonic_ns", lambda: now[0])
    monkeypatch.setattr(interfaces, "read_interface", reader)
    tracker = interfaces.InterfaceTracker("eth0")
    now[0] = 500_000_000
    tracker.refresh()
    assert len(reads) == 1
    current[0] = InterfaceState("eth0", frozenset({ip_address("192.0.2.2")}))
    now[0] = 1_000_000_000
    assert tracker.state_at(now[0]).addresses == current[0].addresses
    assert tracker.state_at(500_000_000).addresses == frozenset({ip_address("192.0.2.1")})
    current[0] = InterfaceState("eth0", available=False)
    now[0] = 2_000_000_000
    assert not tracker.state_at(now[0]).available
    assert tracker.failures == 1
    # A re-created interface has its own index, and does not rewrite prior samples.
    current[0] = InterfaceState("eth0", index=9)
    now[0] = 3_000_000_000
    assert tracker.state_at(now[0]).index == 9
    assert not tracker.state_at(2_000_000_000).available


def test_old_frames_become_unknown_after_bounded_history_expires(monkeypatch):
    now = [0]
    monkeypatch.setattr(interfaces.time, "monotonic_ns", lambda: now[0])
    monkeypatch.setattr(interfaces, "read_interface", lambda name: InterfaceState(name))
    tracker = interfaces.InterfaceTracker("eth0")
    for step in range(1, 20):
        now[0] = step * 1_000_000_000
        tracker.refresh()
    assert not tracker.state_at(0).available
    assert tracker.state_at(now[0]).available


@pytest.mark.parametrize("seconds", [0, -1, float("nan"), float("inf")])
def test_refresh_interval_must_be_positive_and_finite(seconds):
    with pytest.raises(ValueError):
        interfaces.InterfaceTracker("eth0", refresh_seconds=seconds)
