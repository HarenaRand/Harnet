"""Single-pass IP accounting; no packet-content deduplication (retransmissions count)."""

from collections import Counter
from dataclasses import asdict

from harnet.core.capture import CapturedFrame
from harnet.core.decoder import DecodeResult, InterfaceState, decode_frame
from harnet.core.models import Direction, TrafficCounter


class PacketAccounting:
    """One instance per selected interface, called once per consumed frame.

    total_ip counts every validated base IP header, including unsupported transport.
    flow_ip is a subset, never added back into total_ip. This is not app attribution.
    """

    def __init__(self, interface: str):
        self.interface = interface
        self._total = Counter()
        self._flow = Counter()
        self._statuses = Counter()
        self._reasons = Counter()
        self._frames = 0
        self._unmeasured = 0
        self._unknown_bytes = 0
        self._unknown_packets = 0

    def consume(self, frame: CapturedFrame, state: InterfaceState) -> DecodeResult:
        if frame.interface != self.interface:
            raise ValueError("Accounting is restricted to its selected interface")
        result = decode_frame(frame, state)
        self._frames += 1
        self._statuses[result.status.value] += 1
        self._reasons[result.reason.value] += 1
        if result.ip_bytes:
            if result.direction is None:
                self._unknown_bytes += result.ip_bytes
                self._unknown_packets += 1
            else:
                suffix = "in" if result.direction == Direction.INBOUND else "out"
                self._total[f"bytes_{suffix}"] += result.ip_bytes
                self._total[f"packets_{suffix}"] += 1
                if result.packet is not None:
                    self._flow[f"bytes_{suffix}"] += result.ip_bytes
                    self._flow[f"packets_{suffix}"] += 1
        else:
            self._unmeasured += 1
        return result

    def snapshot(self) -> dict:
        return {
            "frames": self._frames,
            "total_ip": asdict(TrafficCounter(**self._total)),
            "flow_ip": asdict(TrafficCounter(**self._flow)),
            "direction_unknown_bytes": self._unknown_bytes,
            "direction_unknown_packets": self._unknown_packets,
            "unmeasured_frames": self._unmeasured,
            "statuses": dict(self._statuses),
            "reasons": dict(self._reasons),
        }
