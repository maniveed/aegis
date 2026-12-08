"""Sliding-window circuit breaker guarding external provider, JWKS, & storage calls."""

import time


class CircuitBreaker:
    """Sliding failure threshold breaker guarding degraded upstream dependencies."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_seconds: float = 30.0,
    ) -> None:
        """Initialize threshold and cooldown duration for automatic recovery probes."""
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_seconds = max(0.1, recovery_seconds)
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        """Return 'closed', 'open', or 'half_open' reflecting live circuit health."""
        if self._opened_at is None:
            return "closed"
        elapsed = time.monotonic() - self._opened_at
        if elapsed >= self._recovery_seconds:
            return "half_open"
        return "open"

    def allow_request(self) -> bool:
        """Return True unless the breaker is currently tripped inside cooldown."""
        return self.state != "open"

    def record_success(self) -> None:
        """Reset failure counters after a successful upstream call."""
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        """Increment failure counter and open circuit when threshold is reached."""
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold:
            self._opened_at = time.monotonic()
