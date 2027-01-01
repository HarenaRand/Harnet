"""Bounded handoff from a capture worker to a slower consumer."""

from __future__ import annotations

import math
import queue
import threading
import time
from dataclasses import dataclass

from harnet.core.capture import CapturedFrame, CaptureSource, CaptureStats


@dataclass(frozen=True, slots=True)
class CollectorStats:
    captured: int
    queue_dropped: int
    shutdown_discarded: int
    capture: CaptureStats


class Collector:
    """Owns the source after start; keeps existing frames and drops new overflow.

    One consumer calls read(). close() discards pending frames and joins the worker.
    Worker exceptions are propagated to read() and close(), never silently hidden.
    """

    def __init__(self, source: CaptureSource, *, queue_size: int = 1024):
        if queue_size <= 0:
            raise ValueError("queue_size must be positive")
        self._source = source
        self._queue: queue.Queue[CapturedFrame] = queue.Queue(queue_size)
        self._stop = threading.Event()
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._error: Exception | None = None
        self._captured = 0
        self._queue_dropped = 0
        self._shutdown_discarded = 0
        self._capture_stats = CaptureStats()

    def start(self) -> Collector:
        if self._closed or self._thread is not None:
            raise RuntimeError("Collector cannot be restarted")
        self._thread = threading.Thread(target=self._run, name="harnet-capture", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        next_stats = time.monotonic()
        try:
            while not self._stop.is_set():
                try:
                    frame = self._source.read(0.05)
                except EOFError:
                    break
                if frame is not None:
                    with self._lock:
                        self._captured += 1
                        try:
                            self._queue.put_nowait(frame)
                        except queue.Full:
                            self._queue_dropped += 1
                if time.monotonic() >= next_stats:
                    snapshot = self._source.stats()
                    with self._lock:
                        self._capture_stats = snapshot
                    next_stats = time.monotonic() + 1
        except Exception as exc:
            self._error = exc
        finally:
            try:
                self._source.close()
                with self._lock:
                    self._capture_stats = self._source.stats()
            except Exception as exc:
                if self._error is None:
                    self._error = exc
            self._done.set()

    def read(self, timeout: float) -> CapturedFrame | None:
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be finite and nonnegative")
        if self._closed or self._thread is None:
            raise RuntimeError("Collector is not running")
        deadline = time.monotonic() + timeout
        while True:
            if self._error is not None:
                raise RuntimeError(f"Capture worker failed: {self._error}") from self._error
            try:
                return self._queue.get_nowait()
            except queue.Empty:
                if self._done.is_set():
                    if self._error is not None:
                        raise RuntimeError(f"Capture worker failed: {self._error}") from self._error
                    # The worker may have enqueued its last frame between get and done.
                    try:
                        return self._queue.get_nowait()
                    except queue.Empty:
                        raise EOFError("Capture completed") from None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._done.wait(min(remaining, 0.01))

    def stats(self) -> CollectorStats:
        with self._lock:
            return CollectorStats(
                self._captured, self._queue_dropped, self._shutdown_discarded, self._capture_stats
            )

    def close(self) -> None:
        if self._closed:
            return
        self._stop.set()
        if self._thread is None:
            self._source.close()
        else:
            self._thread.join(timeout=2)
            if self._thread.is_alive():
                raise RuntimeError("Capture worker did not stop within two seconds")
        self._closed = True
        while True:
            try:
                self._queue.get_nowait()
                with self._lock:
                    self._shutdown_discarded += 1
            except queue.Empty:
                break
        if self._error is not None:
            raise RuntimeError(f"Capture worker failed: {self._error}") from self._error

    def __enter__(self) -> Collector:
        return self.start()

    def __exit__(self, *args) -> None:
        self.close()
