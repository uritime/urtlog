"""A forked child must never use or close a persistent reader its parent opened.

RC5.52 ran the gateway with four fork workers. The thread-local pool from
ticket-187 is inherited by a child forked from a thread that already leased a
reader; SQLite connections must not be used across fork (RC5.54 refused an
inherited pool for this reason).
"""
from __future__ import annotations

import json
import os
import sqlite3

import pytest

from urtlog import sqlite_lifecycle

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "evidence.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.execute("INSERT INTO t VALUES (7)")
    yield path
    sqlite_lifecycle.close_persistent_readers()


def _in_child(action):
    """Run ``action`` in a forked child and return its JSON result."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - runs in the child
        os.close(read_fd)
        try:
            result = action()
        except BaseException as error:  # report, never raise into pytest's child copy
            result = {"error": repr(error)}
        os.write(write_fd, json.dumps(result).encode())
        os.close(write_fd)
        os._exit(0)
    os.close(write_fd)
    with os.fdopen(read_fd, "rb") as pipe:
        payload = pipe.read()
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    return json.loads(payload)


def test_child_opens_its_own_reader_instead_of_the_inherited_one(db):
    with sqlite_lifecycle.persistent_reader(db) as reader:
        parent_id = id(reader)
        assert reader.execute("SELECT x FROM t").fetchone()[0] == 7

    def child():
        with sqlite_lifecycle.persistent_reader(db) as reader:
            return {"same": id(reader) == parent_id, "value": reader.execute("SELECT x FROM t").fetchone()[0]}

    assert _in_child(child) == {"same": False, "value": 7}
    # The parent keeps its own reader and it still works after the child exited.
    with sqlite_lifecycle.persistent_reader(db) as reader:
        assert id(reader) == parent_id
        assert reader.execute("SELECT x FROM t").fetchone()[0] == 7


def test_child_close_never_closes_the_parents_readers(db):
    with sqlite_lifecycle.persistent_reader(db) as reader:
        parent_id = id(reader)

    assert _in_child(lambda: {"closed": sqlite_lifecycle.close_persistent_readers()}) == {"closed": 0}
    with sqlite_lifecycle.persistent_reader(db) as reader:
        assert id(reader) == parent_id
        assert reader.execute("SELECT count(*) FROM t").fetchone()[0] == 1


def test_parent_close_still_reports_its_readers(db):
    with sqlite_lifecycle.persistent_reader(db):
        pass
    assert sqlite_lifecycle.close_persistent_readers() == 1
