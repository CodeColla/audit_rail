"""In-process sliding-window rate limits for public, unauthenticated routes (#35).

The same algorithm as trust_center._Windows (which is deliberately not refactored onto this in
1.5.0). One API process per container in production, so a window here is the whole limit
there; with several workers each has its own. That depends on FORWARDED_ALLOW_IPS being right:
too narrow, and every visitor shares the proxy's bucket — which is why public routes also key
a window on the resource itself, a backstop a visitor cannot dodge by changing IP.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException


class Windows:
    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, seconds: int) -> None:
        """Count one request against `key`; 429 with Retry-After once `limit` is reached."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - seconds:
                q.popleft()
            if len(q) >= limit:
                retry = max(1, int(q[0] + seconds - now) + 1)
                raise HTTPException(429, "Too many requests — please try again later.",
                                    headers={"Retry-After": str(retry)})
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
