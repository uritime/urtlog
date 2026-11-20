"""Adapters normalizing monag, diagit, reflex, and dockuri/paxlet/taskand records into UrtEventRecord."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Callable

from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us

_SAFE_SEG_RE = re.compile(r"[^A-Za-z0-9_./:-]+")


def _slug(value: Any, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SEG_RE.sub("-", str(value or "").strip()).strip("-/")
    return cleaned or fallback


def _ts_to_us(value: Any, *, fallback_us: int) -> int:
    if isinstance(value, (int, float)) and value > 0:
        return int(float(value) * 1_000_000)
    if isinstance(value, str) and value.strip():
        try:
            return parse_utc_us(value)
        except ValueError:
            pass
    return fallback_us


def _stable_id(prefix: str, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(raw).hexdigest()[:16]}"


def adapt_reflex_analysis(
    analysis: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `reflex.analysis/v1` events and proposals into canonical UrtEventRecords."""
    now_us = fallback_ts_us or int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    records: list[UrtEventRecord] = []

    for evt in analysis.get("events") or ():
        if not isinstance(evt, dict):
            continue
        at_us = _ts_to_us(evt.get("occurred_at"), fallback_us=now_us)
        repo = evt.get("repository") or "unknown/unknown"
        op_raw = str(evt.get("operation") or "").strip()
        if "://" not in op_raw or any(ch.isspace() for ch in op_raw):
            op_raw = f"reflex://subactor/observation/{_slug(op_raw or evt.get('event_type'), 'event')}"
        op_uri = OperationUri.parse(op_raw)
        outcome = str(evt.get("outcome") or "unknown").lower()
        status = {"success": "succeeded", "ok": "succeeded", "failure": "failed", "failed": "failed"}.get(outcome, "unknown")
        fp = _slug(evt.get("fingerprint") or evt.get("key") or _stable_id("fp", evt), "fp")
        digest = evt.get("evidence_digest")
        in_urn = f"urn:uritime:reflex:source:{_slug(evt.get('source'), 'unknown')}:{int(evt.get('line') or 0)}"
        out_urn = f"urn:uritime:reflex:fingerprint:{fp}"
        records.append(
            UrtEventRecord(
                event_id=_stable_id("rfx", {"fp": fp, "at": at_us, "op": op_uri.raw}),
                kind="log",
                source="reflex",
                urt=UrtTime(at_us=at_us),
                uri=op_uri,
                inputs=(DataRef(urn=in_urn, role="evidence", digest=f"ni:///sha-256;{digest}" if digest else None, sensitivity=sensitivity),),
                outputs=(DataRef(urn=out_urn, role="fingerprint", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor=str(evt.get("actor") or "subactor/reflex"),
                sensitivity=sensitivity,
                summary=str(evt.get("summary") or f"{evt.get('event_type')} ({outcome}, occurrences={evt.get('occurrences', 1)})"),
                metadata={"occurrences": evt.get("occurrences", 1), "fingerprint": fp},
            )
        )

    for prop in analysis.get("proposals") or ():
        if not isinstance(prop, dict):
            continue
        pid = prop.get("proposal_id") or _stable_id("prop", prop)
        repo = prop.get("target_repository") or "unknown/unknown"
        code = str(prop.get("proposal_code") or "proposal").lower()
        records.append(
            UrtEventRecord(
                event_id=f"rfx-plan-{pid}",
                kind="intent",
                source="reflex",
                urt=UrtTime(at_us=now_us),
                uri=OperationUri.parse(f"proc://subactor/reflex/inspect/{code}?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:reflex:proposal:{pid}", role="proposal", sensitivity=sensitivity, planned=True),),
                outputs=(DataRef(urn=f"urn:uritime:receipt:reflex:{pid}", role="receipt", sensitivity=sensitivity, planned=True),),
                status="planned",
                repository=repo,
                actor="subactor/reflex",
                sensitivity=sensitivity,
                summary=str(prop.get("title") or prop.get("rationale") or code),
                metadata={"frequency": prop.get("frequency", 1), "confidence": prop.get("confidence")},
            )
        )
    return records


def adapt_diagit_findings(
    report: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `semcod/diagit` findings / `heyasa.receipt-diagnosis/v1` into canonical UrtEventRecords."""
    now_us = fallback_ts_us or _ts_to_us(report.get("observed_at") or report.get("generated_at"), fallback_us=int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    records: list[UrtEventRecord] = []
    items = report.get("findings") or report.get("items") or report.get("issues") or ()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        repo = item.get("repository") or item.get("repo") or "fleet/all"
        code = str(item.get("code") or item.get("diagnostic") or "finding").lower()
        sev = str(item.get("severity") or "info").lower()
        status = "failed" if any(k in sev for k in ("crit", "err", "fail", "high")) else "succeeded"
        fid = item.get("id") or _stable_id("dgt", {"idx": idx, "repo": repo, "code": code, "at": now_us})
        records.append(
            UrtEventRecord(
                event_id=f"dgt-{fid}",
                kind="log",
                source="diagit",
                urt=UrtTime(at_us=_ts_to_us(item.get("observed_at"), fallback_us=now_us)),
                uri=OperationUri.parse(f"diagit://fleet/audit/{code}?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:git:repo:{repo}", role="repository", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:diagit:finding:{fid}", role="finding", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor="semcod/diagit",
                sensitivity=sensitivity,
                summary=str(item.get("message") or item.get("summary") or f"{code} ({sev})"),
                metadata={"severity": sev, "code": code},
            )
        )
    return records


def adapt_monag_snapshot(
    snapshot: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `semcod/monag` agent/process observation snapshots into canonical UrtEventRecords."""
    now_us = fallback_ts_us or _ts_to_us(snapshot.get("observed_at") or snapshot.get("timestamp"), fallback_us=int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    records: list[UrtEventRecord] = []
    agents = snapshot.get("agents") or snapshot.get("processes") or ()
    for item in agents:
        if not isinstance(item, dict):
            continue
        repo = item.get("repository") or item.get("repo") or "workspace/local"
        agent_kind = str(item.get("agent") or item.get("kind") or "agent").lower()
        pid = item.get("pid") or 0
        task_ref = item.get("ticket") or item.get("task") or f"pid-{pid}"
        state = str(item.get("status") or "started").lower()
        status = {"running": "started", "done": "succeeded", "failed": "failed", "stalled": "unknown"}.get(state, "started")
        eid = _stable_id("mng", {"repo": repo, "agent": agent_kind, "pid": pid, "at": now_us})
        records.append(
            UrtEventRecord(
                event_id=eid,
                kind="log",
                source="monag",
                urt=UrtTime(at_us=now_us),
                uri=OperationUri.parse(f"monag://workspace/{agent_kind}/observe?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:worktree:{repo}:{task_ref}", role="worktree", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:monag:observation:{eid}", role="observation", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor=f"agent:{agent_kind}",
                sensitivity=sensitivity,
                summary=str(item.get("summary") or f"{agent_kind} pid={pid} task={task_ref} ({state})"),
                metadata={"pid": pid, "cwd": item.get("cwd")},
            )
        )
    return records


@dataclass(frozen=True)
class ResolvedCapability:
    """Unified polyglot URI binding across dockuri, paxlet, taskand, and local files/services."""

    uri: str
    runtime: str  # "dockuri" | "paxlet" | "taskand" | "python" | "file" | "http"
    language: str  # "python" | "node" | "rust" | "shell" | "service"
    target: str  # file path, paxlet URN, or service endpoint
    effects: tuple[str, ...] = ("pure",)
    required_permissions: tuple[str, ...] = ()
    entrypoint: Path | None = None
    handler: Callable[[dict[str, Any], dict[str, bytes]], Any] | None = None
    version: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def _normalize_effects(raw: Any) -> tuple[str, ...]:
    if not raw:
        return ("pure",)
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
        return tuple(dict.fromkeys(parts)) or ("pure",)
    if isinstance(raw, (list, tuple, set, frozenset)):
        parts = [str(p).strip().lower() for p in raw if str(p).strip()]
        return tuple(dict.fromkeys(parts)) or ("pure",)
    return ("pure",)


def _paxlet_effects_from_permissions(perms: dict[str, Any]) -> tuple[str, ...]:
    effects: list[str] = []
    fs = perms.get("filesystem") if isinstance(perms.get("filesystem"), dict) else {}
    if fs.get("read"):
        effects.append("read")
    if fs.get("write"):
        effects.append("write")
    if perms.get("network"):
        effects.append("network")
    if perms.get("secrets"):
        effects.append("secret")
    return tuple(effects) if effects else ("pure",)


class PolyglotUriCatalog:
    """Resolve `proc://`, `urn:paxlet:...`, `paxlet://`, `taskand://`, and `file://` addresses without ambient execution."""

    def __init__(self) -> None:
        self._entries: dict[str, ResolvedCapability] = {}

    def register(self, cap: ResolvedCapability) -> None:
        self._entries[cap.uri] = cap

    def register_python(
        self,
        uri: str,
        handler: Callable[[dict[str, Any], dict[str, bytes]], Any],
        *,
        runtime: str = "dockuri",
        effects: tuple[str, ...] = ("pure",),
        required_permissions: tuple[str, ...] = (),
        version: str | None = None,
    ) -> ResolvedCapability:
        cap = ResolvedCapability(
            uri=uri,
            runtime=runtime,
            language="python",
            target=f"python:{getattr(handler, '__name__', 'callable')}",
            effects=_normalize_effects(effects),
            required_permissions=tuple(required_permissions),
            handler=handler,
            version=version,
        )
        self.register(cap)
        return cap

    def load_paxlet_registry(self, registry_json: Path | str) -> int:
        """Load real `paxlet/0.1` `registry/local.json` and each referenced `paxlet.json` manifest."""
        reg_path = Path(registry_json).resolve()
        data = json.loads(reg_path.read_text(encoding="utf-8"))
        entries = data.get("entries") or {}
        registered = 0
        for urn, versions in entries.items():
            if not isinstance(versions, list) or not versions:
                continue
            latest = versions[-1]
            if not isinstance(latest, dict):
                continue
            raw_uri = str(latest.get("uri") or "")
            version = str(latest.get("version") or "0.0.0")
            rel = raw_uri[5:] if raw_uri.startswith("file:") else raw_uri
            paxlet_dir = (reg_path.parent / rel).resolve()
            manifest_path = paxlet_dir / "paxlet.json"
            if not manifest_path.is_file():
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
            effects = _paxlet_effects_from_permissions(perms)
            bindings = [str(b) for b in (manifest.get("bindings") or ()) if isinstance(b, str)]
            actions = manifest.get("actions") if isinstance(manifest.get("actions"), dict) else {}
            for idx, (action_name, action_spec) in enumerate(actions.items()):
                if not isinstance(action_spec, dict):
                    continue
                rt = action_spec.get("runtime") if isinstance(action_spec.get("runtime"), dict) else {}
                lang = str(rt.get("type") or "python").lower()
                entry_rel = str(rt.get("entry") or "")
                entrypoint = (paxlet_dir / entry_rel).resolve() if entry_rel else None
                aliases = [f"{urn}:{action_name}"]
                if idx == 0 or len(actions) == 1:
                    aliases.append(urn)
                for b in bindings:
                    aliases.append(f"{b.rstrip('/')}/{action_name}")
                    if idx == 0 or len(actions) == 1:
                        aliases.append(b.rstrip("/"))
                for alias in dict.fromkeys(aliases):
                    self.register(
                        ResolvedCapability(
                            uri=alias,
                            runtime="paxlet",
                            language=lang,
                            target=str(entrypoint or paxlet_dir),
                            effects=effects,
                            required_permissions=("paxlet:run",),
                            entrypoint=entrypoint,
                            version=version,
                            metadata={"paxlet_urn": urn, "action": action_name, "manifest": str(manifest_path)},
                        )
                    )
                    registered += 1
        return registered

    def load_dockuri_registry(self, registry_path: Path | str) -> int:
        """Load `dockuri` procedure descriptors from JSON (`operations` list) or SQLite (`operations`/`procedures`)."""
        path = Path(registry_path).resolve()
        operations: list[dict[str, Any]] = []
        if path.suffix in {".sqlite", ".sqlite3", ".db"}:
            conn = sqlite3.connect(path)
            conn.row_factory = sqlite3.Row
            try:
                tables = {
                    row["name"]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                table = "operations" if "operations" in tables else ("procedures" if "procedures" in tables else None)
                if table:
                    for row in conn.execute(f"SELECT * FROM {table}").fetchall():
                        operations.append(dict(row))
            finally:
                conn.close()
        else:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                operations = [item for item in raw if isinstance(item, dict)]
            elif isinstance(raw, dict):
                operations = [
                    item for item in (raw.get("operations") or raw.get("procedures") or ()) if isinstance(item, dict)
                ]

        registered = 0
        for op in operations:
            uri = str(op.get("uri") or "").strip()
            if not uri:
                continue
            entry_raw = op.get("entry") or op.get("entrypoint") or op.get("script")
            entrypoint = (path.parent / str(entry_raw)).resolve() if entry_raw else None
            lang = str(op.get("language") or op.get("runtime") or "python").lower()
            if lang not in {"python", "node", "rust", "shell", "service"}:
                lang = "python"
            effects = _normalize_effects(op.get("effects"))
            self.register(
                ResolvedCapability(
                    uri=uri,
                    runtime="dockuri",
                    language=lang,
                    target=str(entrypoint or op.get("target") or uri),
                    effects=effects,
                    required_permissions=("dockuri:call",),
                    entrypoint=entrypoint,
                    version=str(op.get("version") or "") or None,
                    metadata={"status": op.get("status", "declared")},
                )
            )
            registered += 1
        return registered

    def load_taskand_catalog(self, catalog_path: Path | str) -> int:
        """Load `taskand` `proc-catalog.json` (`proc://taskand.dev/.../vN`) into the catalog."""
        path = Path(catalog_path).resolve()
        raw = json.loads(path.read_text(encoding="utf-8"))
        items = (
            raw
            if isinstance(raw, list)
            else (raw.get("procedures") or raw.get("operations") or raw.get("entries") or ())
        )
        registered = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            uri = str(item.get("uri") or "").strip()
            if not uri:
                continue
            entry_raw = item.get("entry") or item.get("entrypoint") or item.get("module")
            entrypoint = (path.parent / str(entry_raw)).resolve() if entry_raw else None
            lang = str(item.get("language") or ("node" if str(entry_raw or "").endswith((".mjs", ".js")) else "python")).lower()
            effects = _normalize_effects(item.get("effects") or ("read",))
            perms = tuple(str(p) for p in (item.get("permissions") or ("taskand:dispatch",)))
            cap = ResolvedCapability(
                uri=uri,
                runtime="taskand",
                language=lang,
                target=str(entrypoint or item.get("target") or uri),
                effects=effects,
                required_permissions=perms,
                entrypoint=entrypoint,
                version=str(item.get("version") or "") or None,
                metadata={"roles": list(item.get("roles") or ())},
            )
            self.register(cap)
            registered += 1
            if uri.startswith("proc://taskand.dev/"):
                shorthand = "taskand://" + uri[len("proc://taskand.dev/") :]
                self.register(
                    ResolvedCapability(
                        uri=shorthand,
                        runtime=cap.runtime,
                        language=cap.language,
                        target=cap.target,
                        effects=cap.effects,
                        required_permissions=cap.required_permissions,
                        entrypoint=cap.entrypoint,
                        version=cap.version,
                        metadata={**cap.metadata, "canonical_uri": uri},
                    )
                )
        return registered

    def list_uris(self) -> list[str]:
        return sorted(self._entries)

    def resolve(self, uri_or_urn: str, *, strict: bool = False) -> ResolvedCapability:
        base = uri_or_urn.split("?", 1)[0]
        if uri_or_urn in self._entries:
            return self._entries[uri_or_urn]
        if base in self._entries:
            return self._entries[base]
        if strict:
            raise KeyError(f"unregistered URI/URN capability (strict): {uri_or_urn}")
        if base.startswith("urn:paxlet:"):
            parts = base.split(":")
            action = parts[-1] if len(parts) >= 4 else "run"
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="paxlet",
                language="python",
                target=f"paxlet://{':'.join(parts[2:])}/{action}",
                effects=("pure",),
                required_permissions=("paxlet:resolve",),
            )
        if base.startswith("taskand://"):
            op = OperationUri.parse(base)
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="taskand",
                language="node",
                target=f"generated/{op.process}/bin.mjs",
                effects=("read",),
                required_permissions=("taskand:dispatch",),
            )
        if base.startswith("proc://"):
            op = OperationUri.parse(base)
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="dockuri",
                language="python",
                target=f"{op.service}:{op.process}.{op.action}",
                effects=("pure",),
                required_permissions=("dockuri:call",),
            )
        raise KeyError(f"unregistered URI/URN capability: {uri_or_urn}")
