"""Hierarchical wellmanifest/scope standards registry and Matryoshka ticket upcaster."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
import time
from typing import Any, Mapping

from .uribus_vocabulary import _classify as _vocab_classify

SCOPE_STANDARDS_SCHEMA = "uritime.uribus.scope-standards/v1"
TICKET_ENVELOPE_SCHEMA = "uritime.uribus.ticket-envelope/v1"
TICKET_BRIEF_SCHEMA = "uritime.uribus.ticket-brief/v1"

SCOPE_URI_RE = re.compile(
    r"^scope://[a-z0-9][a-z0-9.-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}(?:/[a-z0-9][a-z0-9-]{0,62}){0,2}$"
)
_LAYER_SCOPE_RE = re.compile(
    r"^scope://[a-z0-9][a-z0-9.-]{0,62}(?:/[a-z0-9][a-z0-9-]{0,62}){0,4}$"
)
VALIDATION_MODES = frozenset({"observe_only", "tolerant_upcast", "strict_quarantine"})
MAX_INLINE_ATTACHMENT_BYTES = 4096
_DEFAULT_PREPROCESS_STEPS = ("upcast", "attachment_pin", "anomaly_classify", "triz_brief")
_DEFAULT_STATE_ALIASES: dict[str, str] = {
    "cancelled": "canceled",
    "completed": "done",
    "closed": "done",
    "active": "in_progress",
    "pending": "open",
}
_DEFAULT_THRESHOLDS: dict[str, Any] = {
    "short_window_minutes": 60,
    "long_window_hours": 24,
    "baseline_ratio_alert": 2.0,
    "storm_share_alert": 0.5,
    "quarantine_rate_alert": 0.05,
    "min_samples": 5,
}
_DEFAULT_D1_ADVISOR: dict[str, Any] = {
    "enabled": True,
    "model": "d1:3b",
    "min_confidence": 0.55,
    "timeout_seconds": 8.0,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_standards_profiles (
    scope_uri TEXT PRIMARY KEY,
    profile_json TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    updated_at_us INTEGER NOT NULL,
    last_event_id TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scope_standards_updated
    ON scope_standards_profiles(updated_at_us);
"""


def _canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _immutable_safety_floor() -> dict[str, Any]:
    from .contracts import IMMUTABLE_FORBIDDEN_URI_PATTERNS

    return {
        "bus_grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
        "forbidden_uri_patterns": list(IMMUTABLE_FORBIDDEN_URI_PATTERNS),
    }


def scope_ancestry(scope_uri: str) -> list[str]:
    """Validate a scope:// or default layer URI and return ordered inheritance layers."""
    clean = str(scope_uri or "").strip()
    if clean == "default":
        return ["default"]
    if not _LAYER_SCOPE_RE.fullmatch(clean):
        raise ValueError(f"invalid scope_uri {scope_uri!r}; expected scope://<domain>/<org>/<project>[/<ws>[/<user>]]")
    parts = clean[len("scope://") :].split("/")
    layers = ["default"]
    acc = "scope://"
    for idx, seg in enumerate(parts):
        acc = f"{acc}{seg}" if idx == 0 else f"{acc}/{seg}"
        layers.append(acc)
    return layers


def default_scope_standards(scope_uri: str = "default") -> dict[str, Any]:
    """Return baseline configurable standards profile with immutable safety floor."""
    layers = scope_ancestry(scope_uri)
    return {
        "schema": SCOPE_STANDARDS_SCHEMA,
        "scope_uri": layers[-1],
        "validation_mode": "tolerant_upcast",
        "field_aliases": {},
        "state_aliases": dict(_DEFAULT_STATE_ALIASES),
        "preprocessing_steps": list(_DEFAULT_PREPROCESS_STEPS),
        "anomaly_thresholds": dict(_DEFAULT_THRESHOLDS),
        "d1_drift_advisor": dict(_DEFAULT_D1_ADVISOR),
        "custom_rules": [],
        "applied_layers": ["default"],
        "safety_floor": _immutable_safety_floor(),
    }


def _validate_dict_str_str(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} must be a mapping")
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = str(k).strip()
        vs = str(v).strip()
        if not ks or not vs or len(ks) > 120 or len(vs) > 120:
            raise ValueError(f"{label} entries must be bounded non-empty strings")
        out[ks] = vs
    return out


def validate_scope_standards_profile(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a scope standards configuration fail-closed."""
    from .approval_receipts import assert_secret_free
    from .contracts import IMMUTABLE_FORBIDDEN_URI_PATTERNS
    from .decision import DECISION_MODELS

    if not isinstance(raw, Mapping):
        raise ValueError("scope standards profile must be a mapping")
    assert_secret_free(dict(raw), "scope_standards")

    scope_uri = str(raw.get("scope_uri") or "").strip()
    scope_ancestry(scope_uri)

    schema_val = str(raw.get("schema") or SCOPE_STANDARDS_SCHEMA).strip()
    if schema_val != SCOPE_STANDARDS_SCHEMA:
        raise ValueError(f"schema must be {SCOPE_STANDARDS_SCHEMA!r}")

    if any(raw.get(flag) is True for flag in ("bus_grants_authority", "grants_merge_authority", "grants_lease_authority")):
        raise ValueError("scope standards cannot grant bus, merge, or lease authority")

    raw_floor = raw.get("safety_floor")
    if raw_floor is not None:
        if not isinstance(raw_floor, Mapping):
            raise ValueError("safety_floor must be a mapping")
        for flag in ("bus_grants_authority", "grants_merge_authority", "grants_lease_authority"):
            if flag in raw_floor and raw_floor[flag] is not False:
                raise ValueError(f"immutable safety_floor.{flag} must remain False")
        if "forbidden_uri_patterns" in raw_floor:
            supplied = set(str(p) for p in (raw_floor.get("forbidden_uri_patterns") or ()))
            if not set(IMMUTABLE_FORBIDDEN_URI_PATTERNS).issubset(supplied):
                raise ValueError("cannot remove immutable forbidden_uri_patterns from safety_floor")

    out: dict[str, Any] = {"schema": SCOPE_STANDARDS_SCHEMA, "scope_uri": scope_uri}
    if "validation_mode" in raw and raw["validation_mode"] is not None:
        mode = str(raw["validation_mode"]).strip()
        if mode not in VALIDATION_MODES:
            raise ValueError(f"validation_mode must be one of {sorted(VALIDATION_MODES)}")
        out["validation_mode"] = mode
    if "field_aliases" in raw:
        out["field_aliases"] = _validate_dict_str_str(raw["field_aliases"], "field_aliases")
    if "state_aliases" in raw:
        out["state_aliases"] = _validate_dict_str_str(raw["state_aliases"], "state_aliases")
    if "preprocessing_steps" in raw and raw["preprocessing_steps"] is not None:
        steps = raw["preprocessing_steps"]
        if not isinstance(steps, (list, tuple)) or not steps:
            raise ValueError("preprocessing_steps must be a non-empty list")
        out["preprocessing_steps"] = [str(s).strip() for s in steps if str(s).strip()][:16]
    if "anomaly_thresholds" in raw and raw["anomaly_thresholds"] is not None:
        thr = raw["anomaly_thresholds"]
        if not isinstance(thr, Mapping):
            raise ValueError("anomaly_thresholds must be a mapping")
        cleaned_thr: dict[str, Any] = {}
        for k, v in thr.items():
            if k not in _DEFAULT_THRESHOLDS:
                raise ValueError(f"unsupported anomaly threshold {k!r}")
            if isinstance(v, bool) or not isinstance(v, (int, float)) or float(v) <= 0:
                raise ValueError(f"anomaly_thresholds.{k} must be > 0")
            cleaned_thr[k] = int(v) if isinstance(_DEFAULT_THRESHOLDS[k], int) else float(v)
        out["anomaly_thresholds"] = cleaned_thr
    if "d1_drift_advisor" in raw and raw["d1_drift_advisor"] is not None:
        d1 = raw["d1_drift_advisor"]
        if not isinstance(d1, Mapping):
            raise ValueError("d1_drift_advisor must be a mapping")
        d1_out: dict[str, Any] = {}
        if "enabled" in d1:
            if not isinstance(d1["enabled"], bool):
                raise ValueError("d1_drift_advisor.enabled must be boolean")
            d1_out["enabled"] = d1["enabled"]
        if "model" in d1:
            model = str(d1["model"] or "").strip()
            if model not in DECISION_MODELS:
                raise ValueError(f"d1_drift_advisor.model must be one of {sorted(DECISION_MODELS)}")
            d1_out["model"] = model
        if "min_confidence" in d1:
            conf = float(d1["min_confidence"])
            if not 0.0 <= conf <= 1.0:
                raise ValueError("d1_drift_advisor.min_confidence must be in [0.0, 1.0]")
            d1_out["min_confidence"] = conf
        if "timeout_seconds" in d1:
            tout = float(d1["timeout_seconds"])
            if not 0.5 <= tout <= 30.0:
                raise ValueError("d1_drift_advisor.timeout_seconds must be in [0.5, 30.0]")
            d1_out["timeout_seconds"] = tout
        out["d1_drift_advisor"] = d1_out
    if "custom_rules" in raw and raw["custom_rules"] is not None:
        rules = raw["custom_rules"]
        if not isinstance(rules, (list, tuple)) or len(rules) > 64:
            raise ValueError("custom_rules must be a list of at most 64 rules")
        out["custom_rules"] = [copy.deepcopy(dict(r) if isinstance(r, Mapping) else {"rule": str(r)}) for r in rules]

    out["safety_floor"] = _immutable_safety_floor()
    return out


def upsert_scope_standards(
    conn: sqlite3.Connection,
    raw: Mapping[str, Any],
    *,
    last_event_id: str = "",
) -> dict[str, Any]:
    """Validate and persist a scope standards layer into SQLite."""
    normalized = validate_scope_standards_profile(raw)
    digest = _canonical_sha256(normalized)
    now_us = int(time.time() * 1_000_000)
    payload = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with conn:
        conn.execute(
            """
            INSERT INTO scope_standards_profiles (scope_uri, profile_json, content_sha256, updated_at_us, last_event_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(scope_uri) DO UPDATE SET
                profile_json = excluded.profile_json,
                content_sha256 = excluded.content_sha256,
                updated_at_us = excluded.updated_at_us,
                last_event_id = excluded.last_event_id
            """,
            (normalized["scope_uri"], payload, digest, now_us, last_event_id),
        )
    return resolve_effective_scope_standards(conn, normalized["scope_uri"])


def resolve_effective_scope_standards(conn: sqlite3.Connection, scope_uri: str) -> dict[str, Any]:
    """Merge hierarchical standards from default -> domain -> org -> project -> workspace -> user."""
    layers = scope_ancestry(scope_uri)
    effective = default_scope_standards(scope_uri)
    placeholders = ",".join("?" for _ in layers)
    rows = {
        row[0]: json.loads(row[1])
        for row in conn.execute(
            f"SELECT scope_uri, profile_json FROM scope_standards_profiles WHERE scope_uri IN ({placeholders})",
            layers,
        ).fetchall()
    }
    applied: list[str] = ["default"]
    for layer in layers:
        patch = rows.get(layer)
        if not patch:
            continue
        if layer not in applied:
            applied.append(layer)
        for dict_key in ("field_aliases", "state_aliases", "anomaly_thresholds", "d1_drift_advisor"):
            if isinstance(patch.get(dict_key), Mapping):
                effective[dict_key].update(patch[dict_key])
        for scalar_key in ("validation_mode", "preprocessing_steps"):
            if patch.get(scalar_key) is not None:
                effective[scalar_key] = copy.deepcopy(patch[scalar_key])
        if isinstance(patch.get("custom_rules"), list):
            effective["custom_rules"].extend(copy.deepcopy(patch["custom_rules"]))
    effective["scope_uri"] = layers[-1]
    effective["applied_layers"] = applied
    effective["safety_floor"] = _immutable_safety_floor()
    effective["content_sha256"] = _canonical_sha256(effective)
    return effective


def _derive_scope_from_repo(repository: str) -> str:
    if "/" in repository:
        owner, name = repository.split("/", 1)
        clean_owner = re.sub(r"[^a-z0-9-]", "-", owner.lower()).strip("-") or "unknown"
        clean_name = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-") or "unknown"
        return f"scope://github/{clean_owner}/{clean_name}"
    return "scope://github/unknown/unscoped"


def _normalize_attachments(
    raw_attachments: Any,
    *,
    ticket_id: str,
    vault: Any | None,
    drift_signals: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not raw_attachments:
        return []
    items = raw_attachments if isinstance(raw_attachments, (list, tuple)) else [raw_attachments]
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(items[:24]):
        if isinstance(item, Mapping):
            name = str(item.get("name") or item.get("filename") or f"attachment-{idx}").strip()[:120]
            content = item.get("content") if item.get("content") is not None else item.get("body")
            urn = str(item.get("urn") or "").strip()
            raw_bytes = (
                content.encode("utf-8", errors="replace")
                if isinstance(content, str)
                else json.dumps(item, sort_keys=True, ensure_ascii=False).encode("utf-8")
            )
        else:
            name = f"attachment-{idx}"
            content = str(item)
            urn = ""
            raw_bytes = content.encode("utf-8", errors="replace")

        digest = hashlib.sha256(raw_bytes).hexdigest()
        size_bytes = len(raw_bytes)
        if not urn:
            urn = f"urn:uribus:attachment:{ticket_id or 'unknown'}:{digest[:16]}"
        summary = (
            str(content)[:300]
            if isinstance(content, str)
            else json.dumps(item, ensure_ascii=False)[:300]
        )
        pinned_to_vault = size_bytes > MAX_INLINE_ATTACHMENT_BYTES
        if pinned_to_vault:
            if vault is not None and hasattr(vault, "put"):
                try:
                    vault.put(urn, raw_bytes, sensitivity="internal")
                except Exception:
                    pass
            drift_signals.append({"code": "ATTACHMENT_PINNED_TO_VAULT", "urn": urn, "size_bytes": size_bytes})
        out.append(
            {
                "name": name,
                "urn": urn,
                "digest": f"ni:///sha-256;{digest}",
                "sha256": digest,
                "size_bytes": size_bytes,
                "pinned_to_vault": pinned_to_vault,
                "summary": summary,
            }
        )
    return out


def upcast_ticket_envelope(
    raw: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    *,
    vault: Any | None = None,
) -> dict[str, Any]:
    """Losslessly upcast heterogeneous ticket schemas into Matryoshka uribus.ticket-envelope/v1."""
    from .approval_receipts import assert_secret_free

    if not isinstance(raw, Mapping):
        raise ValueError("raw ticket payload must be a mapping")
    assert_secret_free(dict(raw), "ticket_payload")

    # Unwrap Planfile strict_v1 api_body or trigger_events if present
    working: dict[str, Any] = dict(raw)
    source_schema = str(working.get("schema") or working.get("schema_version") or "foreign.unstandardized/v0")
    if isinstance(working.get("api_body"), Mapping):
        for k, v in working["api_body"].items():
            working.setdefault(str(k), v)

    # Apply scope-configured field aliases without destroying original keys
    field_aliases = dict(effective_profile.get("field_aliases") or {})
    mapped: dict[str, Any] = {}
    used_source_keys: set[str] = set()
    for src_key, val in working.items():
        canon_key = field_aliases.get(src_key, src_key)
        if canon_key not in mapped or mapped[canon_key] in (None, "", []):
            mapped[canon_key] = val
        used_source_keys.add(src_key)

    drift_signals: list[dict[str, Any]] = []
    ticket_id = str(
        mapped.get("ticket_id") or mapped.get("id") or mapped.get("ticket") or mapped.get("key") or ""
    ).strip()
    if not ticket_id:
        drift_signals.append({"code": "MISSING_TICKET_ID"})

    repository = str(mapped.get("repository") or mapped.get("repo") or "").strip()
    labels = [str(x).strip() for x in (mapped.get("labels") or ()) if str(x).strip()]
    if not repository:
        for lbl in labels:
            if lbl.startswith(("repository:", "github-repository:")):
                repository = lbl.split(":", 1)[1].strip()
                break
    if not repository:
        drift_signals.append({"code": "MISSING_REPOSITORY"})

    scope_uri = str(mapped.get("scope_uri") or effective_profile.get("scope_uri") or "").strip()
    if not scope_uri or scope_uri == "default":
        scope_uri = _derive_scope_from_repo(repository)

    # Reconcile queue / executor / handler from Subactor envelope-v2 or flat ticket
    executor_obj = mapped.get("executor") if isinstance(mapped.get("executor"), Mapping) else {}
    execution_obj = mapped.get("execution") if isinstance(mapped.get("execution"), Mapping) else {}
    executor = str(
        executor_obj.get("handler")
        or execution_obj.get("assigned_to")
        or (mapped.get("executor") if isinstance(mapped.get("executor"), str) else "")
        or mapped.get("assignee")
        or ""
    ).strip()
    queue = str(execution_obj.get("queue") or mapped.get("queue") or "").strip()
    if executor_obj.get("handler") and execution_obj.get("assigned_to") and executor_obj.get("handler") != execution_obj.get("assigned_to"):
        drift_signals.append(
            {
                "code": "AMBIGUOUS_EXECUTOR_QUEUE",
                "handler": str(executor_obj.get("handler")),
                "assigned_to": str(execution_obj.get("assigned_to")),
            }
        )

    raw_state = str(mapped.get("state") or mapped.get("status") or mapped.get("execution_state") or "").strip()
    state_aliases = {str(k).casefold(): str(v) for k, v in (effective_profile.get("state_aliases") or {}).items()}
    if not raw_state:
        state = "unknown"
        drift_signals.append({"code": "MISSING_STATE"})
    elif raw_state.casefold() in state_aliases:
        state = state_aliases[raw_state.casefold()]
    else:
        state, matched_by = _vocab_classify("ticket_state", raw_state)
        if state == "unknown" or matched_by == "unknown":
            drift_signals.append({"code": "UNKNOWN_STATE", "raw_state": raw_state})

    raw_fc = mapped.get("failure_class")
    if mapped.get("outcome") == "failed" and (not raw_fc or raw_fc == "none"):
        drift_signals.append({"code": "MISSING_FAILURE_CLASS"})

    title = str(mapped.get("title") or mapped.get("name") or mapped.get("summary") or ticket_id or "untitled").strip()[:200]
    desc = str(mapped.get("description") or mapped.get("task") or mapped.get("body") or mapped.get("detail") or "").strip()
    attachments = _normalize_attachments(mapped.get("attachments"), ticket_id=ticket_id, vault=vault, drift_signals=drift_signals)

    known_canonical = {
        "schema", "schema_version", "ticket_id", "id", "ticket", "key", "repository", "repo",
        "scope_uri", "state", "status", "execution_state", "queue", "executor", "execution",
        "assignee", "title", "name", "summary", "description", "task", "body", "detail",
        "labels", "attachments", "failure_class", "reason_code", "outcome", "api_body",
    }
    preserved_extensions = {k: copy.deepcopy(v) for k, v in working.items() if k not in known_canonical and field_aliases.get(k, k) not in known_canonical}
    if preserved_extensions:
        drift_signals.append({"code": "UNMAPPED_FIELDS", "fields": sorted(preserved_extensions)[:20]})

    validation_mode = str(effective_profile.get("validation_mode") or "tolerant_upcast")
    fatal_drift = any(d["code"] in {"MISSING_TICKET_ID", "UNKNOWN_STATE", "AMBIGUOUS_EXECUTOR_QUEUE"} for d in drift_signals)
    quarantined = validation_mode == "strict_quarantine" and fatal_drift

    canonical = {
        "ticket_id": ticket_id or "unidentified",
        "scope_uri": scope_uri,
        "repository": repository,
        "state": state,
        "raw_state": raw_state,
        "queue": queue,
        "executor": executor,
        "title": title,
        "description_summary": desc[:600],
        "labels": labels,
        "failure_class": str(raw_fc) if raw_fc else None,
        "reason_code": str(mapped.get("reason_code")) if mapped.get("reason_code") else None,
        "attachments": attachments,
    }
    envelope = {
        "schema": TICKET_ENVELOPE_SCHEMA,
        "source_schema": source_schema,
        "validation_mode": validation_mode,
        "quarantined": quarantined,
        "canonical": canonical,
        "drift_signals": drift_signals,
        "preserved_extensions": preserved_extensions,
        "advisory_only": True,
        "grants_authority": False,
    }
    envelope["content_sha256"] = _canonical_sha256(envelope)
    return envelope
