"""UriBus pilot handlers: read-only sandbox last-check query and PLAN->LOG telemetry metrics."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from math import ceil
from typing import Any

from .dsl import DataRef, UrtEventRecord
from .security_acl import SENSITIVITY_RANK, AccessContext
from .store import UrtLogStore

_SANDBOX_SERVICES = ("shs", "twinpilot", "sandbox")
_TERMINAL_STATUSES = frozenset({"succeeded", "deployed", "failed", "canceled"})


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


def _urn_refs_by_event_id(store: UrtLogStore, event_ids: list[str]) -> dict[str, list[tuple[str, str, str]]]:
    refs: dict[str, list[tuple[str, str, str]]] = {}
    if not event_ids:
        return refs
    for start in range(0, len(event_ids), 900):
        batch = event_ids[start : start + 900]
        placeholders = ",".join("?" for _ in batch)
        rows = store.conn.execute(
            f"SELECT event_id, urn, res_path, sensitivity FROM event_urns WHERE event_id IN ({placeholders})",
            batch,
        ).fetchall()
        for r in rows:
            refs.setdefault(str(r["event_id"]), []).append(
                (str(r["urn"]), str(r["res_path"] or ""), str(r["sensitivity"]))
            )
    return refs


def _policy_may_drop_on_urn(store: UrtLogStore, ctx: AccessContext) -> bool:
    """Return True if ACL evaluation on event URNs could drop a row for this caller."""
    policy = store.policy
    if policy.default_on_deny == "drop" and ctx.clearance_rank < max(SENSITIVITY_RANK.values()):
        return True
    return any(rule.target == "urn" and rule.on_deny == "drop" for rule in policy.rules)


def _query_visible_pilot_rows(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    columns_sql: str,
    since_us: int,
    limit: int,
    kind: str | None = None,
    source: str | None = None,
    use_at_us: bool = False,
) -> list[tuple[Any, bool, str, str]]:
    """Fetch bounded metric columns and apply URI/URN ACL checks without full record JSON hydration."""
    time_col = "e.at_us" if use_at_us else "e.range_end_us"
    clauses = [f"{time_col} >= ?"]
    params: list[Any] = [int(since_us)]
    if kind:
        clauses.append("e.kind = ?")
        params.append(kind)
    if source:
        clauses.append("e.source = ?")
        params.append(source)
    params.append(max(1, min(2000, int(limit))))
    sql = (
        f"SELECT {columns_sql}, e.event_id, e.uri_raw, e.op_path, e.uri_service, "
        f"e.log_type, e.sensitivity, e.owner_principal "
        f"FROM events e WHERE {' AND '.join(clauses)} "
        f"ORDER BY e.at_us DESC, e.seq DESC LIMIT ?"
    )
    raw_rows = store.conn.execute(sql, params).fetchall()
    if not raw_rows:
        return []
    urns_map = (
        _urn_refs_by_event_id(store, [str(r["event_id"]) for r in raw_rows])
        if _policy_may_drop_on_urn(store, ctx)
        else {}
    )
    visible: list[tuple[Any, bool, str, str]] = []
    for r in raw_rows:
        ok, uri_allowed, eff_uri_raw, eff_uri_svc = store.policy.check_event_row(
            ctx,
            uri_raw=str(r["uri_raw"]),
            uri_service=str(r["uri_service"]),
            op_path=str(r["op_path"] or ""),
            log_type=str(r["log_type"] or "lifecycle"),
            sensitivity=str(r["sensitivity"]),
            owner_principal=r["owner_principal"],
            urn_refs=urns_map.get(str(r["event_id"]), ()),
        )
        if ok:
            visible.append((r, uri_allowed, eff_uri_raw, eff_uri_svc))
    return visible


def _empty_plan_to_log_metrics(
    window_seconds: int,
    tenant: str | None,
    source: str | None,
    stale_after: int,
) -> dict[str, Any]:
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
        "unsettled_stale": 0,
        "awaiting_explicit_execution": 0,
        "explicit_execution_in_flight": 0,
        "explicit_execution_unknown": 0,
        "stale_after_seconds": stale_after,
        "conversion_rate": 0.0,
        "success_rate": 0.0,
        "median_plan_to_log_ms": None,
        "p95_plan_to_log_ms": None,
        "blocker_counts": {},
        "unsettled_plan_ids": [],
    }


def _build_terminal_log_entry(
    log_row: Any,
    status_lower: str,
    uri_allowed: bool,
) -> tuple[str, int, Any, str]:
    summary_val = "[redacted]" if not uri_allowed else str(log_row["summary"] or "")
    err_code = None if not uri_allowed else log_row["err_code"]
    return (status_lower, int(log_row["at_us"] or 0), err_code, summary_val)


def _index_terminal_pilot_logs(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    source: str | None,
    log_since_us: int,
    bounded: int,
) -> dict[str, tuple[str, int, Any, str]]:
    log_cols = (
        "e.causation_id, e.status, e.at_us, e.summary, "
        "CASE WHEN LOWER(e.status) = 'failed' "
        "THEN json_extract(e.record_json, '$.metadata.receipt.error.code') ELSE NULL END AS err_code"
    )
    logs_by_causation: dict[str, tuple[str, int, Any, str]] = {}
    for log_row, uri_allowed, _, _ in _query_visible_pilot_rows(
        store,
        ctx,
        columns_sql=log_cols,
        kind="log",
        source=source or None,
        since_us=log_since_us,
        limit=bounded,
        use_at_us=(source == "uribus"),
    ):
        cid = str(log_row["causation_id"] or "")
        status_lower = str(log_row["status"] or "").lower()
        if cid and cid not in logs_by_causation and status_lower in _TERMINAL_STATUSES:
            logs_by_causation[cid] = _build_terminal_log_entry(log_row, status_lower, uri_allowed)
    return logs_by_causation


def _plan_matches_filters(
    row: Any,
    uri_allowed: bool,
    *,
    exclude_plan_id: str | None,
    tenant: str | None,
) -> bool:
    pid = str(row["event_id"])
    if exclude_plan_id and pid == exclude_plan_id:
        return False
    if tenant:
        row_tenant = str(row["tenant_val"] or "default") if uri_allowed else "default"
        if row_tenant != tenant:
            return False
    return True


def _record_settled_plan(
    status: str,
    row: Any,
    log_entry: tuple[str, int, Any, str] | None,
    counts: Counter[str],
    blocker_counts: Counter[str],
    latencies_ms: list[float],
) -> None:
    counts[status] += 1
    plan_us = int(row["at_us"] or 0)
    log_us = log_entry[1] if log_entry is not None else 0
    if plan_us > 0 and log_us >= plan_us:
        latencies_ms.append((log_us - plan_us) / 1000.0)
    if status == "failed" and log_entry is not None:
        code = str(log_entry[2] or log_entry[3] or "failed")
        blocker_counts[code] += 1


def _record_explicit_pending_phase(row: Any, counts: Counter[str]) -> None:
    claim_phase = row["claim_phase"]
    if claim_phase == "planned" or (claim_phase is None and row["idem_id"] is None):
        counts["awaiting_explicit_execution"] += 1
    elif claim_phase == "running":
        counts["explicit_execution_in_flight"] += 1
    else:
        counts["explicit_execution_unknown"] += 1


def _record_pending_plan(
    pid: str,
    row: Any,
    now_us: int,
    stale_after: int,
    counts: Counter[str],
    unsettled_plan_ids: list[str],
    *,
    uri_allowed: bool = False,
) -> None:
    counts["pending"] += 1
    if uri_allowed and row["explicit_only"]:
        _record_explicit_pending_phase(row, counts)
    plan_us = int(row["at_us"] or 0)
    if plan_us <= 0 or now_us - plan_us > stale_after * 1_000_000:
        counts["stale"] += 1
    if len(unsettled_plan_ids) < 50:
        unsettled_plan_ids.append(pid)


def _aggregate_plan_rows(
    plans: list[tuple[Any, bool, Any, Any]],
    settled: dict[str, str],
    logs_by_causation: dict[str, tuple[str, int, Any, str]],
    *,
    exclude_plan_id: str | None,
    tenant: str | None,
    now_us: int,
    stale_after: int,
) -> tuple[int, Counter[str], Counter[str], list[float], list[str]]:
    counts: Counter[str] = Counter()
    blocker_counts: Counter[str] = Counter()
    latencies_ms: list[float] = []
    unsettled_plan_ids: list[str] = []
    plans_total = 0

    for row, uri_allowed, _, _ in plans:
        if not _plan_matches_filters(row, uri_allowed, exclude_plan_id=exclude_plan_id, tenant=tenant):
            continue
        plans_total += 1
        pid = str(row["event_id"])
        log_entry = logs_by_causation.get(pid)
        status = settled.get(pid)
        if status is None and log_entry is not None:
            status = log_entry[0]
        if status in _TERMINAL_STATUSES:
            _record_settled_plan(status, row, log_entry, counts, blocker_counts, latencies_ms)
        else:
            _record_pending_plan(pid, row, now_us, stale_after, counts, unsettled_plan_ids, uri_allowed=uri_allowed)
    return plans_total, counts, blocker_counts, latencies_ms, unsettled_plan_ids


def _summarize_plan_to_log_metrics(
    *,
    window_seconds: int,
    tenant: str | None,
    source: str | None,
    stale_after: int,
    plans_total: int,
    counts: Counter[str],
    blocker_counts: Counter[str],
    latencies_ms: list[float],
    unsettled_plan_ids: list[str],
) -> dict[str, Any]:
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
        "unsettled_stale": counts["stale"],
        "awaiting_explicit_execution": counts["awaiting_explicit_execution"],
        "explicit_execution_in_flight": counts["explicit_execution_in_flight"],
        "explicit_execution_unknown": counts["explicit_execution_unknown"],
        "stale_after_seconds": stale_after,
        "conversion_rate": round(settled_total / plans_total, 4) if plans_total else 0.0,
        "success_rate": round(counts["succeeded"] / plans_total, 4) if plans_total else 0.0,
        "median_plan_to_log_ms": median_ms,
        "p95_plan_to_log_ms": p95_ms,
        "blocker_counts": dict(blocker_counts),
        "unsettled_plan_ids": unsettled_plan_ids,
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
    stale_after_seconds: int = 120,
) -> dict[str, Any]:
    """Compute ACL-filtered PLAN->LOG conversion, latency percentiles, blockers, and pending plans.

    ``unsettled_pending`` counts every plan without a terminal log, including one that
    started a moment ago. ``unsettled_stale`` counts only plans older than
    ``stale_after_seconds``. The explicit-execution fields distinguish guarded plans
    awaiting a caller from guarded executions whose reservation is already running.
    """
    now_us = _now_us()
    stale_after = max(0, int(stale_after_seconds))
    since_us = now_us - max(1, int(window_seconds)) * 1_000_000
    bounded = max(1, min(int(limit), 5000))
    plan_cols = (
        "e.at_us, e.source = 'uribus' AND "
        "json_type(e.record_json, '$.metadata.requires_explicit_execution') = 'true' AS explicit_only, "
        "json_extract(e.record_json, '$.metadata.idem_id') AS idem_id, "
        "CASE WHEN e.source = 'uribus' AND "
        "json_type(e.record_json, '$.metadata.requires_explicit_execution') = 'true' THEN "
        "(SELECT phase FROM uribus_idempotency WHERE plan_event_id = e.event_id "
        "AND idem_id = json_extract(e.record_json, '$.metadata.idem_id')) END AS claim_phase"
    )
    if tenant:
        plan_cols += ", json_extract(e.record_json, '$.metadata.tenant') AS tenant_val"
    plans = _query_visible_pilot_rows(
        store,
        ctx,
        columns_sql=plan_cols,
        kind="intent",
        source=source or None,
        since_us=since_us,
        limit=bounded,
        use_at_us=(source == "uribus"),
    )
    if not plans:
        return _empty_plan_to_log_metrics(window_seconds, tenant, source, stale_after)

    settled = store.settled_plan_statuses(str(r["event_id"]) for r, _, _, _ in plans)
    min_plan_us = min((int(r["at_us"] or 0) for r, _, _, _ in plans), default=since_us)
    logs_by_causation = _index_terminal_pilot_logs(
        store,
        ctx,
        source=source,
        log_since_us=max(since_us, min_plan_us),
        bounded=bounded,
    )
    plans_total, counts, blocker_counts, latencies_ms, unsettled_plan_ids = _aggregate_plan_rows(
        plans,
        settled,
        logs_by_causation,
        exclude_plan_id=exclude_plan_id,
        tenant=tenant,
        now_us=now_us,
        stale_after=stale_after,
    )
    return _summarize_plan_to_log_metrics(
        window_seconds=window_seconds,
        tenant=tenant,
        source=source,
        stale_after=stale_after,
        plans_total=plans_total,
        counts=counts,
        blocker_counts=blocker_counts,
        latencies_ms=latencies_ms,
        unsettled_plan_ids=unsettled_plan_ids,
    )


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
    rows = _query_visible_pilot_rows(
        store,
        ctx,
        columns_sql="e.source",
        since_us=since_us,
        limit=bounded_limit,
    )
    sources: Counter[str] = Counter()
    sandbox_services: Counter[str] = Counter()
    uribus_events = 0
    for row, _, uri_raw, uri_svc in rows:
        src = str(row["source"] or "unknown")
        sources[src] += 1
        uri_svc_lower = uri_svc.lower()
        if src == "uribus" or uri_raw.startswith("proc://uribus/"):
            uribus_events += 1
        if uri_svc_lower in _SANDBOX_SERVICES:
            sandbox_services[uri_svc_lower] += 1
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
            stale_after_seconds=int(args.get("stale_after_seconds", 120)),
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

    bus.register_handler(
        "proc://uribus/template/publish",
        lambda args, env: bus.publish_template(
            str(args["uri"]),
            steps=args.get("steps") or (),
            parameters=args.get("parameters"),
            summary=str(args.get("summary") or ""),
            actor=env.actor,
            tenant=args.get("tenant") or env.tenant,
            sensitivity=str(args.get("sensitivity") or "internal"),
            status=str(args.get("status") or "active"),
            inputs=args.get("inputs") or (),
            outputs=args.get("outputs") or (),
            metadata=args.get("metadata"),
        ).to_dict(),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )
    bus.register_handler(
        "proc://uribus/template/instantiate",
        lambda args, env: bus.instantiate_template(
            str(args["template_event_id"]),
            at_us=args.get("at_us"),
            arguments=args.get("arguments"),
            actor=env.actor,
            tenant=args.get("tenant") or env.tenant,
            causation_id=args.get("causation_id") or env.causation_id,
            step_seconds=int(args.get("step_seconds") or 0),
        ).to_dict(),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )
    bus.register_handler(
        "proc://uribus/trigger/register",
        lambda args, env: bus.register_trigger(
            str(args["uri"]),
            on_uri_pattern=str(args.get("on_uri_pattern") or "*"),
            on_kind=str(args.get("on_kind") or "sensor"),
            on_statuses=args.get("on_statuses") or ("alert", "critical"),
            target_template_id=args.get("target_template_id"),
            target_uri=args.get("target_uri"),
            summary=str(args.get("summary") or ""),
            actor=env.actor,
            tenant=args.get("tenant") or env.tenant,
            sensitivity=str(args.get("sensitivity") or "internal"),
            inputs=args.get("inputs") or (),
            outputs=args.get("outputs") or (),
            metadata=args.get("metadata"),
        ).to_dict(),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )
    bus.register_handler(
        "proc://uribus/sensor/publish",
        lambda args, env: bus.publish_sensor(
            str(args["uri"]),
            status=str(args.get("status") or "ok"),
            readings=args.get("readings"),
            summary=str(args.get("summary") or ""),
            actor=env.actor,
            tenant=args.get("tenant") or env.tenant,
            sensitivity=str(args.get("sensitivity") or "internal"),
            inputs=args.get("inputs") or (),
            outputs=args.get("outputs") or (),
            metadata=args.get("metadata"),
            evaluate_triggers=bool(args.get("evaluate_triggers", True)),
        ),
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )

    def _list_proactive(args: dict[str, Any], env: Any) -> dict[str, Any]:
        ctx = _caller_ctx(env.actor)
        limit = max(1, min(int(args.get("limit", 100)), 500))
        req_kind = args.get("kind")
        kinds = (str(req_kind),) if req_kind in {"template", "trigger", "sensor"} else ("template", "trigger", "sensor")
        items = {
            k: bus.store.query(ctx, kind=k, limit=limit, order_asc=False)
            for k in kinds
        }
        return {"schema": "uritime.uribus.proactive-list/v1", "items": items}

    bus.register_handler(
        "proc://uribus/proactive/list",
        _list_proactive,
        allowed_roles=("assistant", "ops", "admin", "node", "system"),
        sensitivity="internal",
    )
