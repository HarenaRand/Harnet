"""Bounded, timestamped interface snapshots for address changes and queued frames."""

import math
import socket
import time
from collections import deque
from ipaddress import ip_address

import psutil

from harnet.core.decoder import InterfaceState


def read_interface(interface: str) -> InterfaceState:
    try:
        index = socket.if_nametoindex(interface)
        entries = psutil.net_if_addrs().get(interface)
        if entries is None:
            return InterfaceState(interface, available=False)
        addresses, mac = set(), None
        for entry in entries:
            if entry.family in {socket.AF_INET, socket.AF_INET6}:
                addresses.add(ip_address(entry.address.split("%", 1)[0]))
            elif entry.family == psutil.AF_LINK:
                parts = entry.address.split(":")
                if len(parts) == 6:
                    candidate = bytes(int(part, 16) for part in parts)
                    if candidate != bytes(6):
                        mac = candidate
        return InterfaceState(interface, frozenset(addresses), mac, index)
    except (OSError, ValueError, psutil.Error):
        return InterfaceState(interface, available=False)


class InterfaceTracker:
    """Poll at most once per second; retain 16 samples, never apply new state backwards.

    Changes between polls cannot be timed exactly. Frames older than retained state
    have unknown direction. Failed snapshots replace old addresses, avoiding reuse.
    """

    def __init__(self, interface: str, *, refresh_seconds: float = 1.0):
        if not math.isfinite(refresh_seconds) or refresh_seconds <= 0:
            raise ValueError("refresh_seconds must be finite and positive")
        self.interface = interface
        self._interval = int(refresh_seconds * 1_000_000_000)
        self._history: deque[tuple[int, InterfaceState]] = deque(maxlen=16)
        self.failures = 0
        self.refresh()

    def refresh(self) -> None:
        now = time.monotonic_ns()
        if self._history and now - self._history[-1][0] < self._interval:
            return
        state = read_interface(self.interface)
        sampled_at = time.monotonic_ns()
        self.failures += int(not state.available)
        self._history.append((sampled_at, state))

    def state_at(self, observed_ns: int) -> InterfaceState:
        self.refresh()
        for sampled_at, state in reversed(self._history):
            if sampled_at <= observed_ns:
                return state
        return InterfaceState(self.interface, available=False)
