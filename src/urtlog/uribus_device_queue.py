"""Durable per-device command queue controlled through UriBus (ticket-137).

UriBus is the source of truth for device commands; transports such as the TellMesh
gateway only receive what a dispatcher leases from here. Operators inspect and steer
each device's queue with ``proc://uribus/device/queue/*``:

``list`` · ``enqueue`` · ``cancel`` · ``clear`` · ``hold`` · ``release`` · ``reprioritize``
and dispatchers use ``lease`` / ``ack``. Lanes follow ``LanePriority`` (0 = P0_ALARM …
5 = P5_TELEMETRY); within a lane commands run oldest first. Expired commands never run.
Every mutation is appended to URTLog as ``proc://uribus/device/queue/<op>``.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .dsl import parse_dsl_line

QUEUE_SCHEMA = "uritime.uribus.device-queue/v1"
DEVICE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
COMMAND_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
MAX_COMMAND_BYTES = 4096
DEFAULT_LANE = 1  # P1_COMMAND
DEFAULT_TTL_S = 3600
MAX_TTL_S = 7 * 86400
ACTIVE = ("queued", "leased")
READ_ROLES = ("ops", "admin", "system", "assistant", "node")
CONTROL_ROLES = ("ops", "admin", "system")
DISPATCH_ROLES = ("system", "node")
DEVICE_QUEUE_HANDLERS: tuple[str, ...] = tuple(
    f"proc://uribus/device/queue/{op}"
    for op in ("list", "enqueue", "cancel", "clear", "hold", "release", "reprioritize", "lease", "ack")
)


class DeviceQueueError(ValueError):
    """Invalid request or state for a device queue operation."""


def _device(value: Any) -> str:
    device = str(value or "").strip()
    if not DEVICE_RE.fullmatch(device):
        raise DeviceQueueError("device must match [A-Za-z0-9_-]{1,64}")
    return device


def _lane(value: Any) -> int:
    lane = DEFAULT_LANE if value is None else value
    if type(lane) is not int or not 0 <= lane <= 5:
        raise DeviceQueueError("lane must be an integer 0..5")
    return lane


class DeviceCommandQueue:
    """SQLite-backed queue: one row per command, one hold row per held device."""

    def __init__(self, state_dir: Path | str, *, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(state_dir) / "device-queue.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self._lock = threading.Lock()
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS commands (
                    id TEXT PRIMARY KEY, device TEXT NOT NULL, lane INTEGER NOT NULL,
                    command TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL,
                    expires_at REAL NOT NULL, lease_until REAL, attempts INTEGER NOT NULL DEFAULT 0,
                    result TEXT, requested_by TEXT NOT NULL, idempotency_key TEXT UNIQUE,
                    updated_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS commands_device ON commands (device, status, lane, created_at);
                CREATE TABLE IF NOT EXISTS holds (
                    device TEXT PRIMARY KEY, held_by TEXT NOT NULL, reason TEXT NOT NULL, held_at REAL NOT NULL);
            """)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10.0)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA synchronous=NORMAL")
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        out = dict(row)
        out["command"] = json.loads(out["command"])
        return out

    def _expire(self, db: sqlite3.Connection, device: str, now: float) -> None:
        has_expired = db.execute(
            "SELECT 1 FROM commands WHERE device=? AND ("
            "(status='queued' AND expires_at<=?) OR (status='leased' AND lease_until<=?)"
            ") LIMIT 1",
            (device, now, now),
        ).fetchone()
        if has_expired is None:
            return
        db.execute("UPDATE commands SET status='expired', updated_at=? "
                   "WHERE device=? AND status='queued' AND expires_at<=?", (now, device, now))
        # A lease that outlived its window returns to the queue (or expires).
        db.execute("UPDATE commands SET status='queued', lease_until=NULL, updated_at=? "
                   "WHERE device=? AND status='leased' AND lease_until<=?", (now, device, now))

    def _get(self, db: sqlite3.Connection, device: str, command_id: str) -> dict[str, Any]:
        row = db.execute("SELECT * FROM commands WHERE id=? AND device=?", (command_id, device)).fetchone()
        if row is None:
            raise DeviceQueueError("command not found for this device")
        return self._row(row)

    def enqueue(self, device: Any, command: Any, *, actor: str, lane: Any = None,
                ttl_s: Any = None, idempotency_key: str | None = None) -> dict[str, Any]:
        device, lane = _device(device), _lane(lane)
        if not isinstance(command, dict) or not COMMAND_TYPE_RE.fullmatch(str(command.get("type") or "")):
            raise DeviceQueueError("command must be an object with a lower-case 'type'")
        encoded = json.dumps(command, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if len(encoded.encode()) > MAX_COMMAND_BYTES:
            raise DeviceQueueError(f"command exceeds {MAX_COMMAND_BYTES} bytes")
        ttl = DEFAULT_TTL_S if ttl_s is None else ttl_s
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL_S:
            raise DeviceQueueError(f"ttl_s must be an integer 1..{MAX_TTL_S}")
        now = self.clock()
        with self._lock, self._db() as db:
            if idempotency_key:
                existing = db.execute("SELECT * FROM commands WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                if existing is not None:
                    return self._row(existing) | {"deduplicated": True}
            command_id = "dcq_" + uuid.uuid4().hex[:16]
            db.execute("INSERT INTO commands (id, device, lane, command, status, created_at, expires_at, "
                       "requested_by, idempotency_key, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (command_id, device, lane, encoded, "queued", now, now + ttl, actor,
                        idempotency_key or None, now))
            return self._get(db, device, command_id)

    def list(self, device: Any, *, include_finished: bool = False, limit: int = 100) -> dict[str, Any]:
        device = _device(device)
        now = self.clock()
        with self._lock, self._db() as db:
            self._expire(db, device, now)
            where = "" if include_finished else " AND status IN ('queued','leased')"
            rows = db.execute(f"SELECT * FROM commands WHERE device=?{where} "
                              "ORDER BY lane, created_at LIMIT ?", (device, max(1, min(int(limit), 500)))).fetchall()
            hold = db.execute("SELECT * FROM holds WHERE device=?", (device,)).fetchone()
            counts = dict(db.execute("SELECT status, COUNT(*) FROM commands WHERE device=? GROUP BY status",
                                     (device,)).fetchall())
        return {"schema": QUEUE_SCHEMA, "device": device, "held": dict(hold) if hold else None,
                "counts": counts, "commands": [self._row(r) for r in rows]}

    def _set_status(self, device: Any, command_id: Any, status: str, *, allowed: tuple[str, ...],
                    result: str | None = None) -> dict[str, Any]:
        device, now = _device(device), self.clock()
        with self._lock, self._db() as db:
            self._expire(db, device, now)
            current = self._get(db, device, str(command_id or ""))
            if current["status"] not in allowed:
                raise DeviceQueueError(f"command is {current['status']}, not one of {', '.join(allowed)}")
            db.execute("UPDATE commands SET status=?, result=?, lease_until=NULL, updated_at=? WHERE id=?",
                       (status, result, now, current["id"]))
            return self._get(db, device, current["id"])

    def cancel(self, device: Any, command_id: Any) -> dict[str, Any]:
        return self._set_status(device, command_id, "cancelled", allowed=ACTIVE)

    def clear(self, device: Any) -> dict[str, Any]:
        device, now = _device(device), self.clock()
        with self._lock, self._db() as db:
            self._expire(db, device, now)
            cleared = db.execute("UPDATE commands SET status='cancelled', updated_at=? "
                                 "WHERE device=? AND status='queued'", (now, device)).rowcount
        return {"device": device, "cancelled": cleared}

    def hold(self, device: Any, *, actor: str, reason: str = "") -> dict[str, Any]:
        device = _device(device)
        with self._lock, self._db() as db:
            db.execute("INSERT OR REPLACE INTO holds (device, held_by, reason, held_at) VALUES (?,?,?,?)",
                       (device, actor, str(reason)[:200], self.clock()))
        return {"device": device, "held": True}

    def release(self, device: Any) -> dict[str, Any]:
        device = _device(device)
        with self._lock, self._db() as db:
            released = db.execute("DELETE FROM holds WHERE device=?", (device,)).rowcount
        return {"device": device, "held": False, "released": bool(released)}

    def reprioritize(self, device: Any, command_id: Any, lane: Any) -> dict[str, Any]:
        device, lane, now = _device(device), _lane(lane), self.clock()
        with self._lock, self._db() as db:
            current = self._get(db, device, str(command_id or ""))
            if current["status"] != "queued":
                raise DeviceQueueError(f"command is {current['status']}, only queued commands can move lanes")
            db.execute("UPDATE commands SET lane=?, updated_at=? WHERE id=?", (lane, now, current["id"]))
            return self._get(db, device, current["id"])

    def lease(self, device: Any, *, lease_s: int = 60) -> dict[str, Any] | None:
        """Hand the next runnable command to a dispatcher; nothing while the device is held."""
        device, now = _device(device), self.clock()
        with self._lock, self._db() as db:
            self._expire(db, device, now)
            if db.execute("SELECT 1 FROM holds WHERE device=?", (device,)).fetchone():
                return None
            row = db.execute("SELECT * FROM commands WHERE device=? AND status='queued' "
                             "ORDER BY lane, created_at LIMIT 1", (device,)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE commands SET status='leased', lease_until=?, attempts=attempts+1, updated_at=? "
                       "WHERE id=?", (now + max(5, min(int(lease_s), 3600)), now, row["id"]))
            return self._get(db, device, row["id"])

    def ack(self, device: Any, command_id: Any, *, ok: bool, detail: str = "") -> dict[str, Any]:
        return self._set_status(device, command_id, "done" if ok else "failed",
                                allowed=("leased",), result=str(detail)[:500])


def _audit(facade: Any, ctx: Any, op: str, device: str, command_id: str | None, ok: bool = True) -> None:
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = f"urn:uritime:device-command:{command_id}" if command_id else f"urn:uritime:device-queue:{device}"
    line = (f"LOG URT(at={at}) URI(proc://uribus/device/queue/{op}) URN_IN(urn:device:{device}) "
            f"URN_OUT({out}) STATUS({'succeeded' if ok else 'failed'})")
    try:
        facade.store.append(parse_dsl_line(line, source="uribus", actor=ctx.principal,
                                           owner_principal=ctx.principal))
    except Exception:  # audit is best effort; the queue state is already durable
        pass


def register_device_queue_handlers(facade: Any, ctx_resolver: Any) -> DeviceCommandQueue:
    """Register proc://uribus/device/queue/* on the facade's UriBus."""
    queue = DeviceCommandQueue(facade.store.state_dir)
    bus = facade.uribus

    def op(
        name: str,
        roles: tuple[str, ...],
        fn: Callable[[Any, dict[str, Any]], Any],
        audited: bool = True,
        ephemeral_if: Callable[[Any], bool] | None = None,
    ) -> None:
        def handler(arguments: dict[str, Any], envelope: Any) -> Any:
            ctx, args = ctx_resolver(envelope), dict(arguments)
            result = fn(ctx, args)
            if audited and not (ephemeral_if is not None and bool(ephemeral_if(result))):
                command_id = None
                if isinstance(result, dict):
                    if isinstance(result.get("id"), str):
                        command_id = result["id"]
                    elif isinstance(result.get("command"), dict) and isinstance(result["command"].get("id"), str):
                        command_id = result["command"]["id"]
                _audit(facade, ctx, name, _device(args.get("device")), command_id)
            return result
        bus.register_handler(
            f"proc://uribus/device/queue/{name}",
            handler,
            allowed_roles=roles,
            sensitivity="internal",
            store_result_in_vault=False,
            ephemeral_if=ephemeral_if,
        )

    op("list", READ_ROLES, lambda c, a: queue.list(a.get("device"), include_finished=bool(a.get("include_finished")),
                                                   limit=int(a.get("limit", 100))), audited=False)
    op("enqueue", CONTROL_ROLES, lambda c, a: queue.enqueue(
        a.get("device"), a.get("command"), actor=c.principal, lane=a.get("lane"),
        ttl_s=a.get("ttl_s"), idempotency_key=a.get("idempotency_key")))
    op("cancel", CONTROL_ROLES, lambda c, a: queue.cancel(a.get("device"), a.get("command_id")))
    op("clear", CONTROL_ROLES, lambda c, a: queue.clear(a.get("device")))
    op("hold", CONTROL_ROLES, lambda c, a: queue.hold(a.get("device"), actor=c.principal,
                                                       reason=str(a.get("reason") or "")))
    op("release", CONTROL_ROLES, lambda c, a: queue.release(a.get("device")))
    op("reprioritize", CONTROL_ROLES, lambda c, a: queue.reprioritize(a.get("device"), a.get("command_id"),
                                                                       a.get("lane")))
    op("lease", DISPATCH_ROLES, lambda c, a: {"command": queue.lease(a.get("device"),
                                                                     lease_s=int(a.get("lease_s", 60)))},
       ephemeral_if=lambda res: isinstance(res, dict) and res.get("command") is None)
    op("ack", DISPATCH_ROLES, lambda c, a: queue.ack(a.get("device"), a.get("command_id"),
                                                      ok=bool(a.get("ok")), detail=str(a.get("detail") or "")))
    return queue
