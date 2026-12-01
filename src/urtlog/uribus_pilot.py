"""UriBus pilot handlers: read-only sandbox last-check query and PLAN->LOG telemetry metrics."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from math import ceil
from typing import Any

from .dsl import DataRef, UrtEventRecord
from .security_acl import AccessContext
from .store import UrtLogStore

_SANDBOX_SERVICES = ("shs", "twinpilot", "sandbox")
_TERMINAL_STATUSES = frozenset({"succeeded", "failed", "canceled"})


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _matches_sandbox_event(row: dict[str, Any], *, service: str | None) -> bool:
    if "uri" in row.get("redacted_fields", ()):
        return False
    uri = row.get("uri") or {}
    uri_svc = str(uri.get("service") or "").lower()
    src = str(row.get("source") or "").lower()
    if service:
        target = service.strip().lower()
        return uri_svc == target or target in src
    return uri_svc in _SANDBOX_SERVICES or "shs" in src or "twinpilot" in src or "sandbox" in src


def _event_sort_key(row: dict[str, Any]) -> tuple[int, int]:
    status = str(row.get("status") or "").lower()
    kind = str(row.get("kind") or "").lower()
    is_terminal = 1 if (kind == "log" and status in _TERMINAL_STATUSES) else 0
    at_us = int((row.get("urt") or {}).get("at_us") or 0)
    return (is_terminal, at_us)


def _latest_shs_repo_test(
    store: UrtLogStore, ctx: AccessContext, repository: str, suite: str | None
) -> dict[str, Any] | None:
    # Native router receipts may keep the repository solely in the test input.
    # Filter before ordering so unrelated suites cannot exhaust the caller's limit.
    sql = """
        SELECT record_json FROM events
        WHERE kind = 'log' AND status IN ('succeeded', 'failed', 'canceled')
          AND uri_raw = source AND source IN (
              'proc://shs/router/repo_test_completed', 'proc://shs/router/repo_test_failed'
          )
          AND coalesce(repository, json_extract(record_json, '$.metadata.out.input.repository')) = ?
    """
    params = [repository]
    if suite is not None:
        sql += " AND json_extract(record_json, '$.metadata.out.input.suite') = ?"
        params.append(suite)

    for row in store.conn.execute(sql + " ORDER BY at_us DESC, seq DESC", params):
        record = UrtEventRecord.from_dict(json.loads(row["record_json"]))
        visible = store.policy.project_record(record, ctx)
        if visible is not None and "uri" not in visible.get("redacted_fields", ()):
            return {**visible, "repository": repository}
    return None


def query_last_sandbox_check(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    service: str | None = None,
    repository: str | None = None,
    suite: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Read the newest ACL-visible SHS/TwinPilot/sandbox check event from UrtLogStore."""
    bounded = max(1, min(int(limit), 500))
    services = (service.strip().lower(),) if service and service.strip() else _SANDBOX_SERVICES
    filtered: list[dict[str, Any]] = []
    if suite is not None:
        if not isinstance(suite, str) or not suite.strip() or not repository or "shs" not in services:
            raise ValueError("suite requires a repository, a non-empty suite name and SHS")
    else:
        candidates = [
            row for svc in services
            for row in store.query(ctx, kind="log", uri_service=svc, repository=repository, limit=bounded, order_asc=False)
        ]
        filtered = [row for row in candidates if _matches_sandbox_event(row, service=service)]
        if not filtered:
            fallback = store.query(ctx, repository=repository, limit=min(500, bounded * 4), order_asc=False)
            filtered = [row for row in fallback if _matches_sandbox_event(row, service=service)]

    if repository and "shs" in services:
        native = _latest_shs_repo_test(store, ctx, repository, suite)
        if native is not None:
            filtered.insert(0, native)

    if not filtered:
        return {
            "schema": "uritime.uribus.sandbox-last-check/v1",
            "found": False,
            "service": service,
            "repository": repository,
            **({"suite": suite} if suite is not None else {}),
            "check": None,
        }

    # Prefer newest terminal log event first, then fall back to newest matching event.
    latest = max(filtered, key=_event_sort_key)
    uri = latest.get("uri") or {}
    urt = latest.get("urt") or {}
    outputs = latest.get("outputs") or []
    return {
        "schema": "uritime.uribus.sandbox-last-check/v1",
        "found": True,
        "event_id": latest.get("event_id"),
        "kind": latest.get("kind"),
        "status": latest.get("status"),
        "stage": latest.get("stage"),
        "source": latest.get("source"),
        "uri": uri.get("raw"),
        "service": uri.get("service"),
        "repository": latest.get("repository"),
        **({"suite": suite} if suite is not None else {}),
        "actor": latest.get("actor"),
        "at_us": urt.get("at_us"),
        "causation_id": latest.get("causation_id"),
        "run_id": latest.get("run_id"),
        "summary": latest.get("summary"),
        "outputs": [
            {k: out.get(k) for k in ("urn", "role", "digest", "sensitivity") if out.get(k) is not None}
            for out in outputs
            if isinstance(out, dict)
        ],
    }


def compute_plan_to_log_metrics(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    window_seconds: int = 86400,
    tenant: str | None = None,
    source: str | None = "uribus",
    exclude_plan_id: str | None = None,
    limit: int = 1000,
) -> dict[str, Any]:
    """Compute ACL-filtered PLAN->LOG conversion, latency percentiles, blockers, and pending plans."""
    since_us = _now_us() - max(1, int(window_seconds)) * 1_000_000
    bounded = max(1, min(int(limit), 5000))
    plans = store.query(ctx, kind="intent", source=source or None, since_us=since_us, limit=bounded, order_asc=False)
    if not plans:
        return {
            "schema": "uritime.uribus.plan-to-log-metrics/v1",
            "window_seconds": int(window_seconds),
            "tenant": tenant,
            "source": source or None,
            "plans_total": 0,
            "settled_total": 0,
            "settled_succeeded": 0,
            "settled_failed": 0,
            "settled_canceled": 0,
            "unsettled_pending": 0,
            "conversion_rate": 0.0,
            "success_rate": 0.0,
            "median_plan_to_log_ms": None,
            "p95_plan_to_log_ms": None,
            "blocker_counts": {},
            "unsettled_plan_ids": [],
        }
    settled = store.settled_plan_statuses(str(r["event_id"]) for r in plans)
    min_plan_us = min((int((r.get("urt") or {}).get("at_us") or 0) for r in plans), default=since_us)
    log_since_us = max(since_us, min_plan_us)
    logs_by_causation: dict[str, dict[str, Any]] = {}
    for log_row in store.query(ctx, kind="log", source=source or None, since_us=log_since_us, limit=bounded, order_asc=False):
        cid = str(log_row.get("causation_id") or "")
        if cid and cid not in logs_by_causation and str(log_row.get("status") or "").lower() in _TERMINAL_STATUSES:
            logs_by_causation[cid] = log_row

    counts: Counter[str] = Counter()
    blocker_counts: Counter[str] = Counter()
    latencies_ms: list[float] = []
    unsettled_plan_ids: list[str] = []
    plans_total = 0

    for row in plans:
        pid = str(row["event_id"])
        if exclude_plan_id and pid == exclude_plan_id:
            continue
        meta = row.get("metadata") or {}
        if tenant and str(meta.get("tenant") or "default") != tenant:
            continue
        plans_total += 1
        status = settled.get(pid)
        log_row = logs_by_causation.get(pid)
        if status is None and log_row is not None:
            status = str(log_row.get("status") or "").lower()
        if status in _TERMINAL_STATUSES:
            counts[status] += 1
            plan_us = int((row.get("urt") or {}).get("at_us") or 0)
            log_us = int(((log_row or {}).get("urt") or {}).get("at_us") or 0)
            if plan_us > 0 and log_us >= plan_us:
                latencies_ms.append((log_us - plan_us) / 1000.0)
            if status == "failed" and log_row is not None:
                err = ((log_row.get("metadata") or {}).get("receipt") or {}).get("error") or {}
                code = str(err.get("code") or log_row.get("summary") or "failed")
                blocker_counts[code] += 1
        else:
            counts["pending"] += 1
            if len(unsettled_plan_ids) < 50:
                unsettled_plan_ids.append(pid)

    settled_total = counts["succeeded"] + counts["failed"] + counts["canceled"]
    latencies_ms.sort()
    median_ms = round(latencies_ms[len(latencies_ms) // 2], 3) if latencies_ms else None
    p95_idx = max(0, ceil(0.95 * len(latencies_ms)) - 1) if latencies_ms else 0
    p95_ms = round(latencies_ms[p95_idx], 3) if latencies_ms else None
    return {
        "schema": "uritime.uribus.plan-to-log-metrics/v1",
        "window_seconds": int(window_seconds),
        "tenant": tenant,
        "source": source or None,
        "plans_total": plans_total,
        "settled_total": settled_total,
        "settled_succeeded": counts["succeeded"],
        "settled_failed": counts["failed"],
        "settled_canceled": counts["canceled"],
        "unsettled_pending": counts["pending"],
        "conversion_rate": round(settled_total / plans_total, 4) if plans_total else 0.0,
        "success_rate": round(counts["succeeded"] / plans_total, 4) if plans_total else 0.0,
        "median_plan_to_log_ms": median_ms,
        "p95_plan_to_log_ms": p95_ms,
        "blocker_counts": dict(blocker_counts),
        "unsettled_plan_ids": unsettled_plan_ids,
    }


def store_uribus_result_in_vault(
    vault: Any,
    *,
    tenant: str,
    plan_id: str,
    sensitivity: str,
    actor: str,
    receipt: dict[str, Any],
    result: Any,
    force_vault: bool = False,
) -> tuple[DataRef | None, dict[str, Any]]:
    """Persist sensitive or vault-backed UriBus results in UrnVault and redact inline restricted payloads."""
    if vault is None or (sensitivity not in {"restricted", "secret"} and not force_vault):
        return None, receipt
    result_urn = f"urn:uribus:{tenant}:result:{plan_id}"
    payload = result if isinstance(result, (dict, bytes, str)) else {"value": result}
    ref = vault.put(
        result_urn,
        payload,
        sensitivity=sensitivity,
        owner_principal=actor,
        commissioned_by=actor,
        allowed_principals=frozenset({actor}),
    )
    receipt["result_urn"], receipt["result_digest"] = result_urn, ref.digest
    stored = (
        {**receipt, "result": {"vault_urn": result_urn, "digest": ref.digest, "redacted": True}}
        if sensitivity in {"restricted", "secret"}
        else receipt
    )
    return DataRef(urn=result_urn, role="result", digest=ref.digest, sensitivity=sensitivity), stored


def recovery_grant_allowed(
    ctx: AccessContext,
    *,
    owner_principal: str | None,
    handler_roles: frozenset[str] | None,
) -> bool:
    """Verify current caller identity and roles before reconciling or re-executing an unsettled plan."""
    caller_roles = set(ctx.roles)
    owner_ok = ctx.principal == owner_principal or bool({"system", "ops"} & caller_roles)
    role_ok = handler_roles is None or "*" in handler_roles or "system" in caller_roles or bool(handler_roles & caller_roles)
    return owner_ok and role_ok


def compute_uribus_reuse_summary(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    window_seconds: int = 3600,
    tenant: str | None = None,
    exclude_plan_id: str | None = None,
    limit: int = 1000,
) -> dict[str, Any]:
    """Summarize ACL-visible URTLog data reuse across UriBus, sources, and sandbox services."""
    bounded_window = max(60, min(int(window_seconds), 7 * 86400))
    bounded_limit = max(1, min(int(limit), 5000))
    since_us = _now_us() - bounded_window * 1_000_000
    rows = store.query(ctx, since_us=since_us, limit=bounded_limit, order_asc=False)
    sources: Counter[str] = Counter()
    sandbox_services: Counter[str] = Counter()
    uribus_events = 0
    for row in rows:
        src = str(row.get("source") or "unknown")
        sources[src] += 1
        uri_raw = str((row.get("uri") or {}).get("raw") or "")
        uri_svc = str((row.get("uri") or {}).get("service") or "").lower()
        if src == "uribus" or uri_raw.startswith("proc://uribus/"):
            uribus_events += 1
        if uri_svc in _SANDBOX_SERVICES:
            sandbox_services[uri_svc] += 1
    idem_row = store.conn.execute("SELECT COUNT(*) FROM uribus_idempotency").fetchone()
    idem_count = int(idem_row[0]) if idem_row else 0
    metrics = compute_plan_to_log_metrics(
        store,
        ctx,
        window_seconds=bounded_window,
        tenant=tenant,
        source="uribus",
        exclude_plan_id=exclude_plan_id,
        limit=bounded_limit,
    )
    sampled = len(rows)
    return {
        "schema": "uritime.uribus.reuse-summary/v1",
        "window_seconds": bounded_window,
        "events_sampled": sampled,
        "uribus_events": uribus_events,
        "uribus_share": round(uribus_events / sampled, 4) if sampled else 0.0,
        "idempotency_keys_recorded": idem_count,
        "sources": dict(sources.most_common(12)),
        "sandbox_services": {svc: sandbox_services.get(svc, 0) for svc in _SANDBOX_SERVICES},
        "plan_to_log": metrics,
    }


def register_uribus_pilot_handlers(bus: Any) -> None:
    """Register the read-only sandbox last-check pilot and PLAN->LOG telemetry handlers on a UriBus."""

    def _caller_ctx(actor: str) -> AccessContext:
        return AccessContext(principal=actor, roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal")

    bus.register_handler(
        "proc://uribus/sandbox/last-check",
        lambda args, env: query_last_sandbox_check(
            bus.store,
            _caller_ctx(env.actor),
            service=args.get("service"),
            repository=args.get("repository"),
            suite=args.get("suite"),
            limit=int(args.get("limit", 50)),
        ),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
        store_result_in_vault=True,
    )
    bus.register_handler(
        "proc://uribus/metrics/plan-to-log",
        lambda args, env: compute_plan_to_log_metrics(
            bus.store,
            _caller_ctx(env.actor),
            window_seconds=int(args.get("window_seconds", 86400)),
            tenant=args.get("tenant"),
            source=args.get("source", "uribus"),
            exclude_plan_id=env.causation_id,
            limit=int(args.get("limit", 1000)),
        ),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )
    bus.register_handler(
        "proc://uribus/telemetry/reuse-summary",
        lambda args, env: compute_uribus_reuse_summary(
            bus.store,
            _caller_ctx(env.actor),
            window_seconds=int(args.get("window_seconds", 3600)),
            tenant=args.get("tenant"),
            exclude_plan_id=env.causation_id,
            limit=int(args.get("limit", 1000)),
        ),
        allowed_roles=("ops", "admin", "system"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
