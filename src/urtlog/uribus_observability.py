"""Read-only UriBus observability handlers: SQL queries and Heyasa receipts/schedule."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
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
    if not sql:
        raise ValueError("sql query is required")
    if ";" in sql:
        raise ValueError("multiple SQL statements are not allowed")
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
    targets = {req_db: dbs[req_db]} if req_db else dbs
    out: dict[str, Any] = {}
    for name, path in targets.items():
        if not path.exists():
            out[name] = {"path": str(path), "exists": False, "tables": []}
            continue
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3.0)) as conn:
            conn.execute("PRAGMA query_only = ON")
            items = conn.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            tables = []
            for tbl_name, tbl_type in items:
                quoted = '"' + str(tbl_name).replace('"', '""') + '"'
                cols = [{"name": c[1], "type": c[2], "pk": bool(c[5])} for c in conn.execute(f"PRAGMA table_info({quoted})").fetchall()]
                tables.append({"name": tbl_name, "type": tbl_type, "columns": cols})
            out[name] = {"path": str(path), "exists": True, "tables": tables}
    return {"schema": "uritime.uribus.sql-schema/v1", "databases": out}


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
    params = args.get("params")
    if params is not None and not isinstance(params, (list, dict)):
        raise ValueError("params must be a list or JSON object")

    started = time.monotonic()
    deadline = started + 2.0
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)) as conn:
        conn.execute("PRAGMA query_only = ON")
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


def _fetch_heyasa_json(base_url: str, path: str, *, timeout: float = 4.0) -> dict[str, Any]:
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
    cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)

    try:
        payload = _fetch_heyasa_json(base_url, f"/v1/receipts?limit={limit}")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return {"schema": "uritime.uribus.heyasa-receipts-stats/v1", "heyasa_reachable": False, "heyasa_url": base_url, "error": str(exc), "window_seconds": window_seconds, "total": 0, "by_status": {}, "by_engine": {}, "by_action_uri": [], "recent": []}

    receipts = payload.get("receipts") or []
    in_window = [r for r in receipts if isinstance(r, dict) and (dt := _parse_iso_utc(r.get("timestamp"))) is not None and dt >= cutoff]
    by_status = Counter(str(r.get("status") or "unknown") for r in in_window)
    by_engine = Counter(str(r.get("engine") or "unknown") for r in in_window)
    by_uri = Counter(str(r.get("resolved_action_uri") or r.get("process_uri") or "unknown") for r in in_window)
    recent = [{"timestamp": r.get("timestamp"), "status": r.get("status"), "engine": r.get("engine"), "action_uri": r.get("resolved_action_uri") or r.get("process_uri"), "summary": ((r.get("chat_card") or {}).get("summary") if isinstance(r.get("chat_card"), dict) else None)} for r in in_window[:recent_limit]]
    health_summary: dict[str, Any] = {}
    try:
        health = _fetch_heyasa_json(base_url, "/health", timeout=2.5)
        health_summary = {"status": health.get("status"), "reasons": health.get("reasons"), "daemon": health.get("daemon")}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        pass

    return {
        "schema": "uritime.uribus.heyasa-receipts-stats/v1", "heyasa_reachable": True, "heyasa_url": base_url,
        "window_seconds": window_seconds, "fetched_receipts": len(receipts), "total": len(in_window),
        "by_status": dict(sorted(by_status.items())), "by_engine": dict(sorted(by_engine.items())),
        "by_action_uri": [{"uri": u, "count": c} for u, c in by_uri.most_common(20)],
        "recent": recent, "heyasa_health": health_summary,
    }


def _read_systemd_timers() -> list[dict[str, Any]]:
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "list-timers", "--all", "--output=json", "--no-pager"],
            text=True, capture_output=True, timeout=3.0, check=False,
        )
        entries = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else []
        if not isinstance(entries, list):
            return []
        return [
            {"unit": str(i.get("unit") or ""), "activates": str(i.get("activates") or ""), "next": i.get("next"), "left": i.get("left"), "last": i.get("last")}
            for i in entries if isinstance(i, dict) and _TIMER_UNIT_RE.search(str(i.get("unit") or ""))
        ]
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _handle_heyasa_schedule(facade: Any, ctx: Any, args: dict[str, Any]) -> dict[str, Any]:
    base_url = _validate_loopback_base(args.get("heyasa_url"))
    horizon_seconds = max(60.0, min(86400.0, float(args.get("horizon_seconds", 3600.0))))
    include_systemd = bool(args.get("include_systemd", True))
    with facade._store_lock:
        pending_steps = list(facade.task_status(ctx, {}).get("pending_steps") or [])

    heyasa_reachable, heyasa_error = True, None
    scheduled_tasks, sprint_tasks, summary = [], [], None
    try:
        plan = _fetch_heyasa_json(base_url, f"/v1/tickets/plan?horizon_seconds={horizon_seconds}")
        scheduled_tasks = list(plan.get("scheduled_tasks") or [])
        sprint_tasks = list(plan.get("sprint_tasks") or [])
        summary = plan.get("summary")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        heyasa_reachable, heyasa_error = False, str(exc)

    timers = _read_systemd_timers() if include_systemd else []
    return {
        "schema": "uritime.uribus.heyasa-schedule/v1", "horizon_seconds": horizon_seconds,
        "heyasa_reachable": heyasa_reachable, "heyasa_error": heyasa_error, "summary": summary,
        "scheduled_count": len(scheduled_tasks), "sprint_count": len(sprint_tasks),
        "uribus_pending_count": len(pending_steps), "systemd_timer_count": len(timers),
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
