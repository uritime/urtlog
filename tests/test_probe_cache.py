from __future__ import annotations

import time

from urtlog.probe_cache import TtlCache


def test_ttl_cache_hits_and_bypasses():
    cache = TtlCache(max_entries=4)
    assert cache.get(("a",)) is None
    assert cache.set(("a",), 1, 0.05) == 1
    assert cache.get(("a",)) == 1
    assert cache.get(("a",), bypass=True) is None
    time.sleep(0.06)
    assert cache.get(("a",)) is None


def test_ttl_cache_evicts_oldest_and_clears():
    cache = TtlCache(max_entries=8)
    for index in range(8):
        cache.set((index,), index, 60)
    cache.set((99,), 99, 60)
    assert cache.get((0,)) is None
    assert cache.get((99,)) == 99
    cache.clear()
    assert cache.get((1,)) is None
