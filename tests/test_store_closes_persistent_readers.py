"""Closing a store must close the persistent readers it leased, in every thread.

Before ticket-191 ``UrtLogStore.close()`` closed only the writer connection. The
thread-local query-only readers from ticket-187 stayed open, one per thread that
read, pinned to the closed database: RC5.98/RC5.99 reported seven ``unclosed
database`` ResourceWarnings against UrtLog main and none against the bundled copy.
"""
from __future__ import annotations

import gc
import json
import os
import sqlite3
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor

import pytest

from urtlog import sqlite_lifecycle
from urtlog.registry import UnifiedRegistry
from urtlog.store import UrtLogStore


def _lease(store: UrtLogStore) -> sqlite3.Connection:
    with store._evidence_reader() as reader:
        reader.execute("SELECT 1").fetchone()
        return reader


def _is_closed(reader: sqlite3.Connection) -> bool:
    try:
        reader.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_close_closes_readers_in_every_thread(tmp_path):
    store = UrtLogStore(tmp_path)
    with ThreadPoolExecutor(3) as pool:  # threads outlive the close, as in a server
        barrier = threading.Barrier(3)

        def lease_in_worker(_):
            reader = _lease(store)
            barrier.wait(timeout=5)  # three distinct threads, three readers
            return reader

        readers = list(pool.map(lease_in_worker, range(3)))
        readers.append(_lease(store))
        assert len({id(r) for r in readers}) == 4
        store.close()
        assert all(_is_closed(r) for r in readers)


def test_reopened_store_on_the_same_path_gets_a_fresh_reader(tmp_path):
    first = UrtLogStore(tmp_path)
    old = _lease(first)
    first.close()
    with UrtLogStore(tmp_path) as second:
        fresh = _lease(second)
        assert fresh is not old
        assert not _is_closed(fresh)


def test_other_databases_keep_their_readers(tmp_path):
    a = UrtLogStore(tmp_path / "a")
    with UrtLogStore(tmp_path / "b") as b:
        reader_b = _lease(b)
        _lease(a)
        a.close()
        assert not _is_closed(reader_b)
        assert _lease(b) is reader_b


def test_open_close_cycles_leave_no_unclosed_database(tmp_path):
    # Tests that ran earlier in the same process can leave garbage behind (stores
    # opened in their own threads, forked children). That garbage is collected by
    # the gc.collect() below and would then be reported as a leak of *this* test.
    # Drain it before the capture window opens so the assertion only speaks about
    # the twenty cycles below.
    gc.collect()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        for i in range(20):
            with UrtLogStore(tmp_path / str(i)) as store:
                _lease(store)
        gc.collect()
    leaks = [w for w in caught if "unclosed database" in str(w.message)]
    assert leaks == []


def test_readers_shared_by_stores_on_one_path_survive_until_the_last_close(tmp_path):
    first, second = UrtLogStore(tmp_path), UrtLogStore(tmp_path)
    reader = _lease(first)
    first.close()
    assert not _is_closed(reader)  # still serving ``second`` in this thread
    assert _lease(second) is reader
    second.close()
    assert _is_closed(reader)
    first.close()  # a second close must not release another store's ownership


def test_threads_with_their_own_store_on_one_path_do_not_close_each_other(tmp_path):
    # tests/test_facts.py::test_concurrent_imports_ask_once crashed SQLite when the
    # first store to close shut readers that other threads' stores were using.
    UrtLogStore(tmp_path).close()
    barrier = threading.Barrier(4)

    def run(_):
        with UrtLogStore(tmp_path) as store:
            barrier.wait(timeout=5)
            for _ in range(50):
                _lease(store)
        return True

    for _ in range(5):
        with ThreadPoolExecutor(4) as pool:
            assert all(pool.map(run, range(4)))


def test_registry_close_closes_its_readers(tmp_path):
    registry = UnifiedRegistry(tmp_path)
    with registry._reader_connection() as reader:
        reader.execute("SELECT 1").fetchone()
    registry.close()
    assert _is_closed(reader)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
def test_child_close_never_closes_the_parents_readers(tmp_path):
    store = UrtLogStore(tmp_path)
    parent_reader = _lease(store)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - runs in the child
        os.close(read_fd)
        try:
            result = {"closed": sqlite_lifecycle.close_readers_for(store.db_path)}
        except BaseException as error:
            result = {"error": repr(error)}
        os.write(write_fd, json.dumps(result).encode())
        os.close(write_fd)
        os._exit(0)
    os.close(write_fd)
    with os.fdopen(read_fd, "rb") as pipe:
        payload = json.loads(pipe.read())
    os.waitpid(pid, 0)
    assert payload == {"closed": 0}
    assert not _is_closed(parent_reader)
    store.close()
    assert _is_closed(parent_reader)
