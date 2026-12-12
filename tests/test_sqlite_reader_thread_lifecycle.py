"""Finished HTTP handler threads must not retain persistent SQLite readers."""

from __future__ import annotations

import os
import socket
import sqlite3
import threading
from pathlib import Path
from socketserver import BaseRequestHandler

from urtlog import sqlite_lifecycle
from urtlog.server import _LoopbackHTTPServer
from urtlog.sqlite_lifecycle import close_persistent_readers, persistent_reader


def _database(tmp_path: Path) -> Path:
    database = tmp_path / "readers.sqlite3"
    with sqlite3.connect(database) as writer:
        writer.execute("CREATE TABLE events (event_id TEXT)")
        writer.commit()
    return database


def _count_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def _reader_worker(database: Path) -> None:
    with persistent_reader(database) as reader:
        reader.execute("SELECT 1")
    # Mirrors _LoopbackHTTPServer.process_request_thread's finally block.
    close_persistent_readers()


def test_finished_threads_release_persistent_readers(tmp_path: Path) -> None:
    database = _database(tmp_path)
    before = _count_fds()
    for _ in range(20):
        thread = threading.Thread(target=_reader_worker, args=(database,))
        thread.start()
        thread.join()
    assert str(database) not in sqlite_lifecycle._OPEN
    assert _count_fds() <= before + 4


class _ReaderHandler(BaseRequestHandler):
    def handle(self) -> None:
        with persistent_reader(Path(self.server.database_path)) as reader:
            reader.execute("SELECT 1")
        # Deliberately do not close here: the server owns the cleanup.


def test_loopback_server_reclaims_handler_thread_readers(tmp_path: Path) -> None:
    database = _database(tmp_path)
    server = _LoopbackHTTPServer(("127.0.0.1", 0), _ReaderHandler)
    server.database_path = str(database)
    client, handler = socket.socketpair()
    try:
        before = _count_fds()
        thread = threading.Thread(
            target=server.process_request_thread,
            args=(handler, ("127.0.0.1", 0)),
        )
        thread.start()
        thread.join(timeout=10)
        assert not thread.is_alive()
        assert str(database) not in sqlite_lifecycle._OPEN
        assert _count_fds() <= before + 2
    finally:
        client.close()
        handler.close()
        server.server_close()
