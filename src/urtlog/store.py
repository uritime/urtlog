"""Dual-layer canonical JSONL + SQLite WAL/FTS5 temporal event store, lineage graph, and Heyasa context builder."""
from __future__ import annotations

from collections import defaultdict, deque
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime, format_utc_us, parse_utc_us
from .security import AccessContext, SecurityPolicy

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    urt_kind TEXT NOT NULL,
    at_us INTEGER NOT NULL,
    range_start_us INTEGER NOT NULL,
    range_end_us INTEGER NOT NULL,
    step_seconds INTEGER NOT NULL DEFAULT 0,
    anchor TEXT,
    tzid TEXT NOT NULL DEFAULT 'UTC',
    uri_raw TEXT NOT NULL,
    uri_scheme TEXT NOT NULL,
    uri_service TEXT NOT NULL,
    uri_process TEXT NOT NULL,
    uri_action TEXT NOT NULL,
    status TEXT NOT NULL,
    repository TEXT,
    actor TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    owner_principal TEXT,
    causation_id TEXT,
    summary TEXT NOT NULL DEFAULT '',
    record_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_time ON events(range_start_us, range_end_us, at_us);
CREATE INDEX IF NOT EXISTS idx_events_kind_status ON events(kind, status, at_us);
CREATE INDEX IF NOT EXISTS idx_events_source_repo ON events(source, repository, at_us);
CREATE INDEX IF NOT EXISTS idx_events_uri_parts ON events(uri_scheme, uri_service, uri_process, uri_action);
CREATE INDEX IF NOT EXISTS idx_events_causation ON events(causation_id);

CREATE TABLE IF NOT EXISTS event_urns (
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK(direction IN ('in', 'out')),
    urn TEXT NOT NULL,
    role TEXT NOT NULL,
    digest TEXT,
    sensitivity TEXT NOT NULL,
    planned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (event_id, direction, urn, role)
);

CREATE INDEX IF NOT EXISTS idx_event_urns_lookup ON event_urns(urn, direction, event_id);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    uri_raw,
    summary,
    repository,
    source,
    urns
);
"""


def _record_from_json(raw: str) -> UrtEventRecord:
    d = json.loads(raw)
    u = d["urt"]
    urt = UrtTime(
        at_us=int(u["at_us"]),
        start_us=parse_utc_us(u["start"]) if u.get("start") else None,
        end_us=parse_utc_us(u["end"]) if u.get("end") else None,
        step_seconds=int(u.get("step_seconds") or 0),
        anchor=u.get("anchor"),
        tzid=u.get("tzid") or "UTC",
    )
    op = OperationUri.parse(d["uri"]["raw"])
    inputs = tuple(
        DataRef(
            urn=item["urn"],
            role=item.get("role", "primary"),
            digest=item.get("digest"),
            sensitivity=item.get("sensitivity", "internal"),
            planned=bool(item.get("planned", False)),
        )
        for item in d.get("inputs") or ()
    )
    outputs = tuple(
        DataRef(
            urn=item["urn"],
            role=item.get("role", "primary"),
            digest=item.get("digest"),
            sensitivity=item.get("sensitivity", "internal"),
            planned=bool(item.get("planned", False)),
        )
        for item in d.get("outputs") or ()
    )
    return UrtEventRecord(
        event_id=d["event_id"],
        kind=d["kind"],
        source=d["source"],
        urt=urt,
        uri=op,
        inputs=inputs,
        outputs=outputs,
        status=d["status"],
        repository=d.get("repository"),
        actor=d.get("actor", "system"),
        sensitivity=d.get("sensitivity", "internal"),
        owner_principal=d.get("owner_principal"),
        causation_id=d.get("causation_id"),
        summary=d.get("summary", ""),
        metadata=dict(d.get("metadata") or {}),
    )


class UrtLogStore:
    """Append-only JSONL log + disposable SQLite WAL/FTS5 CQRS query projection."""

    def __init__(self, state_dir: Path | str, policy: SecurityPolicy | None = None) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = self.state_dir / "events.jsonl"
        self.db_path = self.state_dir / "urilog.sqlite3"
        self.policy = policy or SecurityPolicy()
        self.conn = sqlite3.connect(self.db_path, timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "UrtLogStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def append(self, record: UrtEventRecord) -> bool:
        """Append one record idempotently to JSONL + SQLite projection. Returns True if newly inserted."""
        serialized = json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO events(
                    event_id, kind, source, urt_kind, at_us, range_start_us, range_end_us,
                    step_seconds, anchor, tzid, uri_raw, uri_scheme, uri_service, uri_process,
                    uri_action, status, repository, actor, sensitivity, owner_principal,
                    causation_id, summary, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.event_id,
                    record.kind,
                    record.source,
                    record.urt.urt_kind,
                    record.urt.at_us,
                    record.urt.range_start_us,
                    record.urt.range_end_us,
                    record.urt.step_seconds,
                    record.urt.anchor,
                    record.urt.tzid,
                    record.uri.raw,
                    record.uri.scheme,
                    record.uri.service,
                    record.uri.process,
                    record.uri.action,
                    record.status,
                    record.repository,
                    record.actor,
                    record.sensitivity,
                    record.owner_principal,
                    record.causation_id,
                    record.summary,
                    serialized,
                ),
            )
            if cur.rowcount == 0:
                return False
            urn_rows = [
                (record.event_id, "in", ref.urn, ref.role, ref.digest, ref.sensitivity, int(ref.planned))
                for ref in record.inputs
            ] + [
                (record.event_id, "out", ref.urn, ref.role, ref.digest, ref.sensitivity, int(ref.planned))
                for ref in record.outputs
            ]
            if urn_rows:
                self.conn.executemany(
                    "INSERT OR IGNORE INTO event_urns(event_id, direction, urn, role, digest, sensitivity, planned) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    urn_rows,
                )
            all_urns = " ".join([*(r.urn for r in record.inputs), *(r.urn for r in record.outputs)])
            self.conn.execute(
                "INSERT INTO events_fts(event_id, uri_raw, summary, repository, source, urns) VALUES (?, ?, ?, ?, ?, ?)",
                (record.event_id, record.uri.raw, record.summary, record.repository or "", record.source, all_urns),
            )
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(serialized + "\n")
        return True

    def append_many(self, records: Iterable[UrtEventRecord]) -> int:
        return sum(1 for rec in records if self.append(rec))

    def query(
        self,
        ctx: AccessContext,
        *,
        kind: str | None = None,
        source: str | None = None,
        repository: str | None = None,
        uri_scheme: str | None = None,
        uri_service: str | None = None,
        uri_process: str | None = None,
        uri_action: str | None = None,
        status: str | None = None,
        input_urn: str | None = None,
        output_urn: str | None = None,
        since_us: int | None = None,
        until_us: int | None = None,
        text_query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query events with multi-dimensional filters, enforcing principal ACLs fail-closed."""
        clauses: list[str] = []
        params: list[Any] = []
        joins: list[str] = []

        if kind:
            clauses.append("e.kind = ?")
            params.append(kind)
        if source:
            clauses.append("e.source = ?")
            params.append(source)
        if repository:
            clauses.append("e.repository = ?")
            params.append(repository)
        if uri_scheme:
            clauses.append("e.uri_scheme = ?")
            params.append(uri_scheme.lower())
        if uri_service:
            clauses.append("e.uri_service = ?")
            params.append(uri_service.lower())
        if uri_process:
            clauses.append("e.uri_process = ?")
            params.append(uri_process)
        if uri_action:
            clauses.append("e.uri_action = ?")
            params.append(uri_action)
        if status:
            clauses.append("e.status = ?")
            params.append(status)
        if since_us is not None:
            clauses.append("e.range_end_us >= ?")
            params.append(int(since_us))
        if until_us is not None:
            clauses.append("e.range_start_us <= ?")
            params.append(int(until_us))
        if input_urn:
            joins.append("JOIN event_urns u_in ON u_in.event_id = e.event_id AND u_in.direction = 'in'")
            clauses.append("u_in.urn = ?")
            params.append(input_urn)
        if output_urn:
            joins.append("JOIN event_urns u_out ON u_out.event_id = e.event_id AND u_out.direction = 'out'")
            clauses.append("u_out.urn = ?")
            params.append(output_urn)
        if text_query:
            joins.append("JOIN events_fts f ON f.event_id = e.event_id")
            clauses.append("events_fts MATCH ?")
            params.append(text_query)

        sql = "SELECT DISTINCT e.record_json, e.at_us, e.seq FROM events e " + " ".join(joins)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY e.at_us DESC, e.seq DESC LIMIT ?"
        params.append(max(1, min(1000, int(limit))))

        results: list[dict[str, Any]] = []
        for row in self.conn.execute(sql, params).fetchall():
            rec = _record_from_json(row["record_json"])
            projected = self.policy.project_record(rec, ctx)
            if projected is not None:
                # Never allow an unauthorized caller to confirm existence of a redacted secret via FTS/URN filter.
                if text_query and "uri" in (projected.get("redacted_fields") or ()):
                    continue
                if input_urn and not any(r.get("urn") == input_urn for r in projected["inputs"]):
                    continue
                if output_urn and not any(r.get("urn") == output_urn for r in projected["outputs"]):
                    continue
                results.append(projected)
        return results

    def trace_lineage(self, urn: str, ctx: AccessContext, *, max_depth: int = 8) -> dict[str, Any]:
        """Trace backward producers and forward consumers of a data URN under caller ACLs."""
        producers = self.query(ctx, output_urn=urn, limit=100)
        consumers = self.query(ctx, input_urn=urn, limit=100)
        upstream_chain: list[dict[str, Any]] = []
        visited_urns = {urn}
        frontier = deque([(p, 1) for p in producers])
        while frontier:
            evt, depth = frontier.popleft()
            upstream_chain.append({"depth": depth, "event_id": evt["event_id"], "dsl": evt["dsl"], "status": evt["status"]})
            if depth >= max_depth:
                continue
            for ref in evt["inputs"]:
                u = ref["urn"]
                if ref.get("redacted") or u in visited_urns:
                    continue
                visited_urns.add(u)
                for parent in self.query(ctx, output_urn=u, limit=50):
                    frontier.append((parent, depth + 1))
        return {
            "urn": urn,
            "producers": producers,
            "consumers": consumers,
            "upstream_chain": upstream_chain,
        }

    def get_record(self, event_id: str) -> UrtEventRecord | None:
        """Fetch raw UrtEventRecord by event_id (internal/executor use; enforce ACLs before exposing)."""
        row = self.conn.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
        if row is None:
            return None
        return _record_from_json(row["record_json"])

    def settled_plan_statuses(self) -> dict[str, str]:
        """Return map of plan event_id -> latest terminal execution LOG status."""
        rows = self.conn.execute(
            """
            SELECT causation_id, status
            FROM events
            WHERE kind = 'log'
              AND causation_id IS NOT NULL
              AND status IN ('succeeded', 'failed', 'canceled')
            ORDER BY seq ASC
            """
        ).fetchall()
        settled: dict[str, str] = {}
        for row in rows:
            settled[str(row["causation_id"])] = str(row["status"])
        return settled

    def plan_dag(
        self,
        ctx: AccessContext,
        *,
        repository: str | None = None,
        include_settled: bool = False,
    ) -> dict[str, Any]:
        """Build a topologically ordered execution DAG from planned `intent` DSL statements."""
        intents = self.query(ctx, kind="intent", status="planned", repository=repository, limit=500)
        settled = {} if include_settled else self.settled_plan_statuses()
        if not include_settled and settled:
            intents = [evt for evt in intents if evt["event_id"] not in settled]
        by_id = {evt["event_id"]: evt for evt in intents}
        out_to_producer: dict[str, str] = {}
        for evt in intents:
            for ref in evt["outputs"]:
                if not ref.get("redacted"):
                    out_to_producer[ref["urn"]] = evt["event_id"]

        deps: dict[str, set[str]] = {eid: set() for eid in by_id}
        adj: dict[str, set[str]] = defaultdict(set)
        for evt in intents:
            eid = evt["event_id"]
            for ref in evt["inputs"]:
                producer_id = out_to_producer.get(ref["urn"])
                if producer_id and producer_id != eid:
                    deps[eid].add(producer_id)
                    adj[producer_id].add(eid)

        # Kahn's topological sort ordered by earliest planned timestamp (EDF)
        ready = sorted([eid for eid, d in deps.items() if not d], key=lambda eid: by_id[eid]["urt"]["at_us"])
        ordered: list[dict[str, Any]] = []
        indegree = {eid: len(d) for eid, d in deps.items()}
        while ready:
            eid = ready.pop(0)
            evt = by_id[eid]
            ordered.append(
                {
                    "event_id": eid,
                    "at": evt["urt"]["at"],
                    "uri": evt["uri"]["raw"],
                    "depends_on": sorted(deps[eid]),
                    "dsl": evt["dsl"],
                }
            )
            for nxt in sorted(adj[eid]):
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    ready.append(nxt)
                    ready.sort(key=lambda item: by_id[item]["urt"]["at_us"])

        cycle_ids = sorted(eid for eid, deg in indegree.items() if deg > 0)
        return {
            "ok": not cycle_ids,
            "steps": ordered,
            "cycle_event_ids": cycle_ids,
        }

    def heyasa_brief(
        self,
        ctx: AccessContext,
        *,
        now_us: int,
        window_seconds: int = 7200,
        repository: str | None = None,
    ) -> dict[str, Any]:
        """Compact, high-signal temporal context brief so Heyasa knows what failed, what is planned, and what to run next."""
        since_us = now_us - int(window_seconds) * 1_000_000
        recent_logs = self.query(ctx, kind="log", repository=repository, since_us=since_us, until_us=now_us, limit=200)
        failures = [e for e in recent_logs if e["status"] in {"failed", "unknown"}]
        by_uri: dict[str, int] = defaultdict(int)
        for evt in failures:
            by_uri[evt["uri"]["raw"]] += 1
        top_hotspots = [
            {"uri": uri, "failures": count}
            for uri, count in sorted(by_uri.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ]
        dag = self.plan_dag(ctx, repository=repository)
        due_now = [
            step for step in dag["steps"]
            if not step["depends_on"] and parse_utc_us(step["at"]) <= now_us
        ]
        return {
            "schema": "uritime.urtlog.heyasa-brief/v1",
            "principal": ctx.principal,
            "window": {"since": format_utc_us(since_us), "until": format_utc_us(now_us)},
            "recent_log_count": len(recent_logs),
            "failure_count": len(failures),
            "top_failure_hotspots": top_hotspots,
            "planned_dag_ok": dag["ok"],
            "planned_steps_count": len(dag["steps"]),
            "ready_to_execute_now": due_now[:10],
            "next_scheduled": dag["steps"][:10],
        }
