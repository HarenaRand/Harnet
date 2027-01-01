"""Raw capture contracts, before packet decoding and application attribution."""

from dataclasses import dataclass, field
from typing import Protocol

from harnet.core.models import ObservationTime


@dataclass(frozen=True, slots=True)
class CapturedFrame:
    interface: str
    link_type: int
    observed_at: ObservationTime
    original_length: int
    captured_length: int
    data: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not 0 <= len(self.data) <= self.captured_length <= self.original_length:
            raise ValueError("Expected copied length <= captured length <= original length")

    @property
    def truncated(self) -> bool:
        return self.captured_length < self.original_length


@dataclass(frozen=True, slots=True)
class CaptureStats:
    """Cumulative libpcap counters; None means unavailable (e.g. offline replay)."""

    received: int | None = None
    dropped: int | None = None
    interface_dropped: int | None = None


class CaptureSource(Protocol):
    """One consumer reads frames; EOFError signals the end of an offline file."""

    def read(self, timeout: float) -> CapturedFrame | None: ...

    def stats(self) -> CaptureStats: ...

    def close(self) -> None: ...
