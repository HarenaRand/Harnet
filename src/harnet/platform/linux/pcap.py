"""Linux libpcap adapter using the third-party ctypes binding, not custom FFI."""

from __future__ import annotations

import ctypes as ct
import math
import os
import socket
import threading
import time
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from harnet.core.capture import CapturedFrame, CaptureStats
from harnet.core.models import ObservationTime

# Keep IPv6 extensions and non-initial fragments for the later decoder.
IP_FILTER = "ip or ip6"
ETHERNET_FILTER = "(ip or ip6) or (vlan and ((ip or ip6) or (vlan and (ip or ip6))))"


class CaptureError(RuntimeError):
    """A libpcap operation failed."""


class CapturePermissionError(CaptureError):
    """The process lacks capture privileges."""


class InterfaceNotFoundError(CaptureError):
    """The requested interface does not exist."""


@dataclass(frozen=True, slots=True)
class CaptureConfig:
    interface: str
    snaplen: int = 256
    buffer_bytes: int = 2 * 1024 * 1024
    buffer_timeout_ms: int = 50

    def __post_init__(self) -> None:
        if not self.interface or "\x00" in self.interface:
            raise ValueError("Choose an explicit interface name")
        if self.interface in {"any", "lo"}:
            raise ValueError("Choose one non-loopback interface; 'any' and 'lo' are excluded")
        if not 64 <= self.snaplen <= 4096:
            raise ValueError("snaplen must be between 64 and 4096 bytes")
        if not 65536 <= self.buffer_bytes <= 64 * 1024 * 1024:
            raise ValueError("buffer_bytes must be between 64 KiB and 64 MiB")
        if not 1 <= self.buffer_timeout_ms <= 1000:
            raise ValueError("buffer_timeout_ms must be between 1 and 1000")


def _binding():
    try:
        import libpcap
    except (ImportError, OSError) as exc:
        raise CaptureError(
            "Cannot load libpcap: install Harnet's dependencies and the system libpcap library"
        ) from exc
    return libpcap


def _text(value: bytes | None) -> str:
    return (value or b"Unknown libpcap error").decode("utf-8", errors="replace")


class PcapSource:
    """Nonblocking live reads; all handle operations are serialized with close.

    Short interruptible waits bound read latency without relying on libpcap's
    buffer timeout to wake an idle capture. Raw bytes never leave this adapter
    through logging or disk writes. A caller must promptly consume/discard them.
    """

    def __init__(self, api, handle, interface: str, *, offline: bool, copy_limit: int):
        self._api = api
        self._handle = handle
        self.interface = interface
        self.link_type = api.datalink(handle)
        self.offline = offline
        self.copy_limit = copy_limit
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._eof = False
        self._final_stats = CaptureStats()

    @classmethod
    def live(cls, config: CaptureConfig) -> PcapSource:
        try:
            socket.if_nametoindex(config.interface)
        except OSError as exc:
            raise InterfaceNotFoundError(f"Interface does not exist: {config.interface}") from exc
        api = _binding()
        errbuf = ct.create_string_buffer(api.PCAP_ERRBUF_SIZE)
        handle = api.create(os.fsencode(config.interface), errbuf)
        if not handle:
            raise CaptureError(_text(errbuf.value))
        try:
            for setter, value in (
                (api.set_snaplen, config.snaplen),
                (api.set_promisc, 0),
                (api.set_timeout, config.buffer_timeout_ms),
                (api.set_buffer_size, config.buffer_bytes),
            ):
                if setter(handle, value) != 0:
                    raise CaptureError(_text(api.geterr(handle)))
            status = api.activate(handle)
            if status < 0:
                detail = _text(api.geterr(handle))
                if status == api.PCAP_ERROR_PERM_DENIED:
                    raise CapturePermissionError(
                        f"Capture permission denied on {config.interface}: {detail}. "
                        "Live capture requires CAP_NET_RAW or an appropriately privileged process."
                    )
                if status == api.PCAP_ERROR_NO_SUCH_DEVICE:
                    raise InterfaceNotFoundError(detail)
                raise CaptureError(detail)
            if status > 0:
                warnings.warn(_text(api.geterr(handle)), RuntimeWarning, stacklevel=2)
            if api.setnonblock(handle, 1, errbuf) != 0:
                raise CaptureError(_text(errbuf.value))
            source = cls(api, handle, config.interface, offline=False, copy_limit=config.snaplen)
            source._install_filter()
            return source
        except BaseException:
            api.close(handle)
            raise

    @classmethod
    def offline_file(cls, path: str | Path, *, copy_limit: int = 256) -> PcapSource:
        """Replay a supplied PCAP without privileges; limit copied bytes in Python."""
        if not 64 <= copy_limit <= 4096:
            raise ValueError("copy_limit must be between 64 and 4096 bytes")
        api = _binding()
        errbuf = ct.create_string_buffer(api.PCAP_ERRBUF_SIZE)
        handle = api.open_offline(os.fsencode(path), errbuf)
        if not handle:
            raise CaptureError(f"Cannot open PCAP: {_text(errbuf.value)}")
        try:
            source = cls(api, handle, "offline", offline=True, copy_limit=copy_limit)
            source._install_filter()
            return source
        except BaseException:
            api.close(handle)
            raise

    def _install_filter(self) -> None:
        if self.link_type < 0:
            raise CaptureError(_text(self._api.geterr(self._handle)))
        expression = ETHERNET_FILTER if self.link_type == 1 else IP_FILTER
        program = self._api.bpf_program()
        if (
            self._api.compile(
                self._handle,
                ct.byref(program),
                expression.encode(),
                1,
                self._api.PCAP_NETMASK_UNKNOWN,
            )
            != 0
        ):
            raise CaptureError(f"Cannot compile capture filter: {self._error()}")
        try:
            if self._api.setfilter(self._handle, ct.byref(program)) != 0:
                raise CaptureError(f"Cannot install capture filter: {self._error()}")
        finally:
            self._api.freecode(ct.byref(program))

    def _error(self) -> str:
        return _text(self._api.geterr(self._handle))

    def read(self, timeout: float) -> CapturedFrame | None:
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be finite and nonnegative")
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._closed.is_set():
                    raise RuntimeError("Capture source is closed")
                if self._eof:
                    raise EOFError("End of PCAP")
                header = ct.POINTER(self._api.pkthdr)()
                data = ct.POINTER(ct.c_ubyte)()
                status = self._api.next_ex(self._handle, ct.byref(header), ct.byref(data))
                if status == 1:
                    h = header.contents
                    if h.caplen > h.len:
                        raise CaptureError("PCAP contains a captured length larger than original")
                    # open_offline and create use microsecond precision by default.
                    utc = datetime.fromtimestamp(h.ts.tv_sec, UTC) + timedelta(
                        microseconds=h.ts.tv_usec
                    )
                    return CapturedFrame(
                        interface=self.interface,
                        link_type=self.link_type,
                        observed_at=ObservationTime(utc, time.monotonic_ns()),
                        original_length=h.len,
                        captured_length=h.caplen,
                        data=ct.string_at(data, min(h.caplen, self.copy_limit)),
                    )
                if status == -2:
                    self._eof = True
                    raise EOFError("End of PCAP")
                if status < 0:
                    raise CaptureError(self._error())
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._closed.wait(min(remaining, 0.01))

    def _stats_unlocked(self) -> CaptureStats:
        if self.offline:
            return CaptureStats()
        result = self._api.stat()
        if self._api.stats(self._handle, ct.byref(result)) != 0:
            raise CaptureError(f"Cannot read capture statistics: {self._error()}")
        return CaptureStats(result.ps_recv, result.ps_drop, result.ps_ifdrop)

    def stats(self) -> CaptureStats:
        with self._lock:
            return self._final_stats if self._closed.is_set() else self._stats_unlocked()

    def close(self) -> None:
        with self._lock:
            if self._closed.is_set():
                return
            try:
                self._final_stats = self._stats_unlocked()
            finally:
                self._api.close(self._handle)
                self._closed.set()

    def __enter__(self) -> PcapSource:
        return self

    def __exit__(self, *args) -> None:
        self.close()
