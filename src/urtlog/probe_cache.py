"""Bounded thread-safe TTL cache shared by read-only UriBus probe modules."""

from __future__ import annotations

import threading
import time
from typing import Any


class TtlCache:
    """Bounded thread-safe monotonic TTL cache for read-only probes."""

    def __init__(self, max_entries: int = 64) -> None:
        self._max = max(8, max_entries)
        self._lock = threading.Lock()
        self._data: dict[tuple[Any, ...], tuple[float, Any]] = {}

    def get(self, key: tuple[Any, ...], *, bypass: bool = False) -> Any:
        if bypass:
            return None
        now = time.monotonic()
        with self._lock:
            hit = self._data.get(key)
            if hit and hit[0] > now:
                return hit[1]
            self._data.pop(key, None)
            return None

    def set(self, key: tuple[Any, ...], value: Any, ttl_seconds: float) -> Any:
        with self._lock:
            if len(self._data) >= self._max:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (time.monotonic() + ttl_seconds, value)
        return value

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
