import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict, Tuple


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: float = 60.0):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, client_key: str) -> Tuple[bool, int]:
        """Return (is_allowed, remaining_quota) for a client IP or token."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            q = self._hits[client_key]
            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= self.max_requests:
                return False, 0

            q.append(now)
            return True, self.max_requests - len(q)

