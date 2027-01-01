"""Horloge système remplaçable par une horloge contrôlée dans les tests."""

from datetime import UTC, datetime
from time import monotonic_ns

from harnet.core.models import ObservationTime


class SystemClock:
    def now(self) -> ObservationTime:
        return ObservationTime(utc=datetime.now(UTC), monotonic_ns=monotonic_ns())
