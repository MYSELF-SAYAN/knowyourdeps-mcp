"""In-memory Time-To-Live (TTL) cache with capacity management."""

import time
from typing import Any


class CacheEntry:
    __slots__ = ("data", "expires_at")

    def __init__(self, data: Any, expires_at: float):
        self.data = data
        self.expires_at = expires_at


class TTLCache:
    """In-memory cache with eviction on read and FIFO capacity capping."""

    def __init__(self, max_size: int = 500):
        self._max_size = max_size
        self._store: dict[str, CacheEntry] = {}

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        if time.time() > entry.expires_at:
            del self._store[key]
            return None
        return entry.data

    def set(self, key: str, data: Any, ttl_seconds: int = 600) -> None:
        if len(self._store) >= self._max_size and key not in self._store:
            # Evict oldest entry (dict keys preserve insertion order in Python 3.7+)
            oldest_key = next(iter(self._store))
            del self._store[oldest_key]
        self._store[key] = CacheEntry(data=data, expires_at=time.time() + ttl_seconds)

    def clear(self) -> None:
        self._store.clear()

    def size(self) -> int:
        return len(self._store)


# Global default cache instance
cache = TTLCache()
