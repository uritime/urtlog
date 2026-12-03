"""Read-only UriBus observability handlers: SQL queries and Heyasa receipts/schedule."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

OBSERVABILITY_URIBUS_HANDLERS: tuple[str, ...] = (
    "proc://uribus/sql/schema",
    "proc://uribus/sql/query",
    "proc://uribus/heyasa/receipts-stats",
    "proc://uribus/heyasa/schedule",
)
_ALLOWED_SQL_ACTIONS: frozenset[int] = frozenset(
    c for c in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, getattr(sqlite3, "SQLITE_RECURSIVE", None)) if c is not None
)
_BLOCKED_SQL_FUNCTIONS: frozenset[str] = frozenset({"load_extension", "fts3_tokenizer", "writefile", "edit"})
_MAX_HTTP_BYTES = 4 * 1024 * 1024
_DEFAULT_HEYASA_URL = "http://127.0.0.1:7080"
_TIMER_UNIT_RE = re.compile(r"(heyasa|urtlog|uribus|validator|planfile|onedev|subactor|tellmesh|resolve)", re.IGNORECASE)
_RECONCILE_TIMER_PREFIX = "validator-local-reconcile@"


class _TtlCache:
    """Bounded thread-safe monotonic TTL cache for read-only observability probes."""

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


_CACHE = _TtlCache()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _allowed_databases(facade: Any) -> dict[str, Path]:
    return {"urilog": Path(facade.store.db_path), "registry": Path(facade.registry.db_path), "device_queue": Path(facade.store.state_dir) / "device-queue.sqlite3"}


def _strip_leading_sql_comments(sql: str) -> str:
    text = sql.lstrip()
    while text:
        if text.startswith("--"):
            nl = text.find("\n")
            text = "" if nl == -1 else text[nl + 1 :].lstrip()
        elif text.startswith("/*"):
            end = text.find("*/")
            if end == -1:
                raise ValueError("unclosed SQL block comment")
            text = text[end + 2 :].lstrip()
        else:
            break
    return text


def _validate_ro_sql(raw_sql: str) -> str:
    sql = _strip_leading_sql_comments(str(raw_sql or "")).rstrip()
    while sql.endswith(";"):
        sql = sql[:-1].rstrip()
    if not sql or ";" in sql:
        raise ValueError("sql query must be a single non-empty statement")
    upper = sql.upper()
    if not (upper.startswith("SELECT") or upper.startswith("WITH") or upper.startswith("EXPLAIN QUERY PLAN SELECT")):
        raise ValueError("only read-only SELECT, WITH, or EXPLAIN QUERY PLAN SELECT statements are allowed")
    return sql


def _sqlite_authorizer(action: int, arg1: str | None, _a2: str | None, _db: str | None, _tr: str | None) -> int:
    if action not in _ALLOWED_SQL_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg1 or "").lower() in _BLOCKED_SQL_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _serialize_cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")[:4096]
    return (value[:4096] + "...") if isinstance(value, str) and len(value) > 4096 else value


def _handle_sql_schema(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    dbs = _allowed_databases(facade)
    req_db = str(args.get("db") or "").strip()
    if req_db and req_db not in dbs:
        raise ValueError(f"unknown db {req_db!r}; choose from {sorted(dbs)}")
    bypass = bool(args.get("bypass_cache", False))
    cache_key = ("sql_schema", str(facade.store.db_path), req_db)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    targets = {req_db: dbs[req_db]} if req_db else dbs
    out: dict[str, Any] = {}
    for name, path in targets.items():
        if not path.exists():
            out[name] = {"path": str(path), "exists": False, "tables": []}
            continue
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3.0)) as conn:
            conn.execute("PRAGMA query_only = ON")
            items = conn.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
            tables = []
            for tbl_name, tbl_type in items:
                quoted = '"' + str(tbl_name).replace('"', '""') + '"'
                cols = [{"name": c[1], "type": c[2], "pk": bool(c[5])} for c in conn.execute(f"PRAGMA table_info({quoted})").fetchall()]
                tables.append({"name": tbl_name, "type": tbl_type, "columns": cols})
            out[name] = {"path": str(path), "exists": True, "tables": tables}
    return _CACHE.set(cache_key, {"schema": "uritime.uribus.sql-schema/v1", "databases": out}, 30.0)


def _handle_sql_query(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    dbs = _allowed_databases(facade)
    db_name = str(args.get("db") or "urilog").strip()
    if db_name not in dbs:
        raise ValueError(f"unknown db {db_name!r}; choose from {sorted(dbs)}")
    db_path = dbs[db_name]
    if not db_path.exists():
        raise FileNotFoundError(f"database {db_name!r} does not exist at {db_path}")

    sql = _validate_ro_sql(str(args.get("sql") or ""))
    limit = max(1, min(500, int(args.get("limit", 100))))
    timeout_s = max(0.5, min(30.0, float(args.get("timeout_seconds", 10.0))))
    params = args.get("params")
    if params is not None and not isinstance(params, (list, dict)):
        raise ValueError("params must be a list or JSON object")

    started = time.monotonic()
    deadline = started + timeout_s
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)) as conn:
        for pragma in ("PRAGMA query_only = ON", "PRAGMA temp_store = MEMORY", "PRAGMA cache_size = -16384", "PRAGMA mmap_size = 67108864"):
            conn.execute(pragma)
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 5000)
        conn.set_authorizer(_sqlite_authorizer)
        cur = conn.execute(sql, params or ())
        columns = [desc[0] for desc in (cur.description or ())]
        fetched = cur.fetchmany(limit + 1)

    rows = [[_serialize_cell(v) for v in row] for row in fetched[:limit]]
    return {
        "schema": "uritime.uribus.sql-result/v1", "db": db_name, "columns": columns,
        "rows": rows, "row_count": len(rows), "truncated": len(fetched) > limit,
        "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
    }


def _validate_loopback_base(raw_url: str | None) -> str:
    candidate = (raw_url or os.environ.get("HEYASA_BASE_URL") or _DEFAULT_HEYASA_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(candidate)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(f"invalid loopback heyasa_url: {candidate!r}")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError(f"non-loopback heyasa_url refused: {host!r}")
        except ValueError as exc:
            raise ValueError(f"non-loopback heyasa_url refused: {host!r}") from exc
    return candidate


def _fetch_heyasa_json(base_url: str, path: str, *, timeout: float = 6.0) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    req = urllib.request.Request(f"{base_url}{path}", headers={"Accept": "application/json"}, method="GET")
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(_MAX_HTTP_BYTES + 1)
    if len(raw) > _MAX_HTTP_BYTES:
        raise ValueError(f"response from heyasa {path} exceeded {_MAX_HTTP_BYTES} bytes")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object from heyasa {path}")
    return data


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt
    except ValueError:
        return None


def _handle_heyasa_receipts_stats(args: dict[str, Any]) -> dict[str, Any]:
    base_url = _validate_loopback_base(args.get("heyasa_url"))
    window_seconds = max(60, min(86400, int(args.get("window_seconds", 3600))))
    limit = max(1, min(2000, int(args.get("limit", 500))))
    recent_limit = max(0, min(100, int(args.get("recent_limit", 20))))
    include_health = bool(args.get("include_health", False))
    bypass = bool(args.get("bypass_cache", False))
    cache_key = ("receipts_stats", base_url, window_seconds, limit, recent_limit, include_health)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    def _safe_health() -> dict[str, Any]:
        try:
            h = _fetch_heyasa_json(base_url, "/health", timeout=2.5)
            return {"status": h.get("status"), "reasons": h.get("reasons"), "daemon": h.get("daemon")}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
            return {}

    health_summary: dict[str, Any] = {}
    try:
        if include_health:
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_rec = pool.submit(_fetch_heyasa_json, base_url, f"/v1/receipts?limit={limit}", timeout=6.0)
                f_hlt = pool.submit(_safe_health)
                payload = f_rec.result()
                health_summary = f_hlt.result()
        else:
            payload = _fetch_heyasa_json(base_url, f"/v1/receipts?limit={limit}", timeout=6.0)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return {"schema": "uritime.uribus.heyasa-receipts-stats/v1", "heyasa_reachable": False, "heyasa_url": base_url, "error": str(exc), "window_seconds": window_seconds, "total": 0, "by_status": {}, "by_engine": {}, "by_action_uri": [], "recent": []}

    cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)
    receipts = payload.get("receipts") or []
    in_window = [r for r in receipts if isinstance(r, dict) and (dt := _parse_iso_utc(r.get("timestamp"))) is not None and dt >= cutoff]
    by_status = Counter(str(r.get("status") or "unknown") for r in in_window)
    by_engine = Counter(str(r.get("engine") or "unknown") for r in in_window)
    by_uri = Counter(str(r.get("resolved_action_uri") or r.get("process_uri") or "unknown") for r in in_window)
    recent = [{"timestamp": r.get("timestamp"), "status": r.get("status"), "engine": r.get("engine"), "action_uri": r.get("resolved_action_uri") or r.get("process_uri"), "summary": ((r.get("chat_card") or {}).get("summary") if isinstance(r.get("chat_card"), dict) else None)} for r in in_window[:recent_limit]]
    result = {
        "schema": "uritime.uribus.heyasa-receipts-stats/v1", "heyasa_reachable": True, "heyasa_url": base_url,
        "window_seconds": window_seconds, "fetched_receipts": len(receipts), "total": len(in_window),
        "by_status": dict(sorted(by_status.items())), "by_engine": dict(sorted(by_engine.items())),
        "by_action_uri": [{"uri": u, "count": c} for u, c in by_uri.most_common(20)],
        "recent": recent, "heyasa_health": health_summary,
    }
    return _CACHE.set(cache_key, result, 5.0)


def _read_systemd_timers(*, bypass_cache: bool = False) -> list[dict[str, Any]]:
    cache_key = ("systemd_timers",)
    if (cached := _CACHE.get(cache_key, bypass=bypass_cache)) is not None:
        return cached
    try:
        proc = subprocess.run(["systemctl", "--user", "list-timers", "--all", "--output=json", "--no-pager"], text=True, capture_output=True, timeout=3.0, check=False)
        entries = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else []
        if not isinstance(entries, list):
            return []
        timers = [{"unit": str(i.get("unit") or ""), "activates": str(i.get("activates") or ""), "next": i.get("next"), "left": i.get("left"), "last": i.get("last")} for i in entries if isinstance(i, dict) and _TIMER_UNIT_RE.search(str(i.get("unit") or ""))]
        return _CACHE.set(cache_key, timers, 15.0)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _fetch_heyasa_plan_cached(base_url: str, horizon_seconds: float, *, bypass_cache: bool) -> tuple[bool, str | None, dict[str, Any]]:
    cache_key = ("heyasa_plan", base_url, int(horizon_seconds))
    if (cached := _CACHE.get(cache_key, bypass=bypass_cache)) is not None:
        return True, None, cached
    try:
        plan = _fetch_heyasa_json(base_url, f"/v1/tickets/plan?horizon_seconds={horizon_seconds}", timeout=10.0)
        return True, None, _CACHE.set(cache_key, plan, 15.0)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return False, str(exc), {}


def _handle_heyasa_schedule(facade: Any, ctx: Any, args: dict[str, Any]) -> dict[str, Any]:
    base_url = _validate_loopback_base(args.get("heyasa_url"))
    horizon_seconds = max(60.0, min(86400.0, float(args.get("horizon_seconds", 3600.0))))
    include_systemd = bool(args.get("include_systemd", True))
    include_reconcile = bool(args.get("include_reconcile_timers", False))
    bypass = bool(args.get("bypass_cache", False))

    with facade._store_lock:
        pending_steps = list(facade.task_status(ctx, {}).get("pending_steps") or [])

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_plan = pool.submit(_fetch_heyasa_plan_cached, base_url, horizon_seconds, bypass_cache=bypass)
        f_timers = pool.submit(_read_systemd_timers, bypass_cache=bypass) if include_systemd else None
        heyasa_reachable, heyasa_error, plan = f_plan.result()
        raw_timers = f_timers.result() if f_timers is not None else []

    scheduled_tasks = list(plan.get("scheduled_tasks") or [])
    sprint_tasks = list(plan.get("sprint_tasks") or [])
    reconcile_count = sum(1 for t in raw_timers if t["unit"].startswith(_RECONCILE_TIMER_PREFIX))
    timers = raw_timers if include_reconcile else [t for t in raw_timers if not t["unit"].startswith(_RECONCILE_TIMER_PREFIX)]
    return {
        "schema": "uritime.uribus.heyasa-schedule/v1", "horizon_seconds": horizon_seconds,
        "heyasa_reachable": heyasa_reachable, "heyasa_error": heyasa_error, "summary": plan.get("summary"),
        "scheduled_count": len(scheduled_tasks), "sprint_count": len(sprint_tasks),
        "uribus_pending_count": len(pending_steps), "systemd_timer_total": len(raw_timers),
        "reconcile_timer_count": reconcile_count, "systemd_timer_count": len(timers),
        "scheduled_tasks": scheduled_tasks, "sprint_tasks": sprint_tasks,
        "uribus_pending_steps": pending_steps, "systemd_timers": timers,
    }


def register_observability_handlers(facade: Any, ctx_resolver: Callable[[Any], Any]) -> None:
    """Register read-only UriBus SQL & Heyasa observability handlers."""
    bus = facade.uribus
    read_roles = ("ops", "admin", "system", "assistant")
    bus.register_handler("proc://uribus/sql/schema", lambda a, _e: _handle_sql_schema(facade, dict(a)), allowed_roles=read_roles, sensitivity="internal", store_result_in_vault=False)
    bus.register_handler("proc://uribus/sql/query", lambda a, _e: _handle_sql_query(facade, dict(a)), allowed_roles=("ops", "admin", "system"), sensitivity="internal", store_result_in_vault=False)
    bus.register_handler("proc://uribus/heyasa/receipts-stats", lambda a, _e: _handle_heyasa_receipts_stats(dict(a)), allowed_roles=read_roles, sensitivity="internal", store_result_in_vault=False)
    bus.register_handler("proc://uribus/heyasa/schedule", lambda a, e: _handle_heyasa_schedule(facade, ctx_resolver(e), dict(a)), allowed_roles=read_roles, sensitivity="internal", store_result_in_vault=False)
