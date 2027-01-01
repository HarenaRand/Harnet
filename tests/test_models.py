from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from harnet.core.clock import SystemClock
from harnet.core.contracts import Resolution, UnresolvedReason
from harnet.core.identity import application_for_process
from harnet.core.models import (
    UNKNOWN_APPLICATION,
    Direction,
    Endpoint,
    FlowKey,
    IPFamily,
    ObservationTime,
    ObservedPacket,
    ProcessIdentity,
    ProcessInstance,
    TrafficCounter,
    TransportProtocol,
)

START = datetime(2027, 1, 1, tzinfo=UTC)


def process(pid=123, started_at=START, path="/usr/bin/curl", name="curl"):
    return ProcessInstance(ProcessIdentity(pid, started_at), name, path)


@pytest.mark.parametrize(
    ("family", "local", "remote"),
    [
        (IPFamily.IPV4, "192.0.2.1", "198.51.100.1"),
        (IPFamily.IPV6, "2001:db8::1", "2001:db8::2"),
    ],
)
@pytest.mark.parametrize("protocol", list(TransportProtocol))
def test_one_flow_key_for_both_directions(family, local, remote, protocol):
    flow = FlowKey(
        "eth0",
        family,
        protocol,
        Endpoint(ip_address(local), 1234),
        Endpoint(ip_address(remote), 443),
    )
    received = ObservedPacket(flow, Direction.INBOUND, ObservationTime(START, 1), 80)
    sent = ObservedPacket(flow, Direction.OUTBOUND, ObservationTime(START, 2), 60)
    assert received.flow == sent.flow
    assert len({received.flow, sent.flow}) == 1


def test_reject_mixed_address_families():
    with pytest.raises(ValueError):
        FlowKey(
            "eth0",
            IPFamily.IPV4,
            TransportProtocol.TCP,
            Endpoint(ip_address("192.0.2.1"), 1234),
            Endpoint(ip_address("2001:db8::1"), 443),
        )


@pytest.mark.parametrize("size", [0, -1])
def test_reject_nonpositive_ip_length(size):
    flow = FlowKey(
        "eth0",
        IPFamily.IPV4,
        TransportProtocol.TCP,
        Endpoint(ip_address("192.0.2.1"), 1234),
        Endpoint(ip_address("198.51.100.1"), 443),
    )
    with pytest.raises(ValueError):
        ObservedPacket(flow, Direction.INBOUND, ObservationTime(START, 1), size)


@pytest.mark.parametrize("port", [-1, 65536])
def test_reject_invalid_port(port):
    with pytest.raises(ValueError):
        Endpoint(ip_address("192.0.2.1"), port)


def test_pid_reuse_does_not_reuse_identity():
    assert process().identity != process(started_at=START + timedelta(seconds=1)).identity


def test_application_groups_by_exact_executable_not_pid_or_name():
    app = application_for_process(process())
    assert app == application_for_process(process(pid=456, name="different-name"))
    assert app.id == "exe:/usr/bin/curl"
    assert app != application_for_process(process(path="/opt/curl", name="curl"))


@pytest.mark.parametrize("path", [None, "", "curl", "/"])
def test_missing_executable_is_unknown(path):
    assert application_for_process(process(path=path)) is UNKNOWN_APPLICATION
    assert UNKNOWN_APPLICATION.id == "unknown"


def test_timestamps_are_normalized_to_utc():
    local = datetime(2027, 1, 1, 3, tzinfo=timezone(timedelta(hours=3)))
    assert ObservationTime(local, 5).utc == START
    assert ProcessIdentity(1, local).started_at == START


def test_reject_naive_timestamps():
    naive = datetime(2027, 1, 1)
    with pytest.raises(ValueError):
        ObservationTime(naive, 5)
    with pytest.raises(ValueError):
        ProcessIdentity(1, naive)


def test_reject_invalid_pid_and_monotonic_time():
    with pytest.raises(ValueError):
        ProcessIdentity(0, START)
    with pytest.raises(ValueError):
        ObservationTime(START, -1)


@pytest.mark.parametrize("reason", list(UnresolvedReason))
def test_unresolved_result_keeps_reason(reason):
    result = Resolution(reason=reason)
    assert result.process is None
    assert result.reason == reason


def test_resolution_requires_exactly_one_outcome():
    assert Resolution(process=process()).reason is None
    with pytest.raises(ValueError):
        Resolution()
    with pytest.raises(ValueError):
        Resolution(process=process(), reason=UnresolvedReason.AMBIGUOUS)


@pytest.mark.parametrize("field", ["bytes_in", "bytes_out", "packets_in", "packets_out"])
def test_counters_reject_negative_values(field):
    with pytest.raises(ValueError):
        TrafficCounter(**{field: -1})
    assert TrafficCounter() == TrafficCounter(0, 0, 0, 0)


def test_system_clock_provides_utc_and_monotonic_time():
    clock = SystemClock()
    first, second = clock.now(), clock.now()
    assert first.utc.tzinfo is UTC
    assert second.monotonic_ns >= first.monotonic_ns
