"""Thread-safe in-memory sliding-window rate limiter (per user)."""

import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional


class RateLimiter:
    def __init__(self, window_seconds: int = 60, time_fn: Callable[[], float] = time.monotonic):
        self.window = window_seconds
        self._time = time_fn
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, user_id: str, limit: int) -> bool:
        """Record a request and return True if the user is within the limit."""
        now = self._time()
        with self._lock:
            q = self._hits[user_id]
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self, user_id: Optional[str] = None) -> None:
        with self._lock:
            if user_id is None:
                self._hits.clear()
            else:
                self._hits.pop(user_id, None)
