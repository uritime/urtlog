"""UriBus CONTRACT mandate normalization, SQLite projection, attenuation, and 8-point fail-closed evaluator."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import fnmatch
import hashlib
import json
import re
import sqlite3
import time
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, format_utc_us, parse_utc_us
from .service_permissions import MUTATING_EFFECTS, VALID_EFFECT_CLASSES, VALID_PLACEMENTS

if TYPE_CHECKING:
    from .approval_receipts import ApprovalReceipt, ApprovalReceiptRegistry

CONTRACT_MANDATE_SCHEMA = "uritime.contract-mandate/v1"
CONTRACT_EVAL_SCHEMA = "uritime.contract-evaluation/v1"
CONTRACT_CLOCK_SKEW_US = 60_000_000
CONTRACT_AUDIT_GRACE_US = 3 * 86_400 * 1_000_000
CONTRACT_RATE_WINDOW_US = 60_000_000

RISK_RANK: dict[str, int] = {"read_only": 0, "reversible": 1, "boundary": 2, "governance": 3}

IMMUTABLE_FORBIDDEN_URI_PATTERNS: tuple[str, ...] = (
    "*pr:merge*",
    "*pr:approve*",
    "*branch-protection*",
    "*delete_repo*",
    "*owner-delegation*",
    "*validator-registry*",
    "proc://governance/owner_handoff*",
)

CONTRACT_URIBUS_HANDLERS: tuple[str, ...] = (
    "proc://uribus/contracts/propose",
    "proc://uribus/contracts/ratify",
    "proc://uribus/contracts/resolve",
    "proc://uribus/contracts/verify",
    "proc://uribus/contracts/revoke",
    "proc://uribus/contracts/list",
    "proc://uribus/contracts/usage",
)

_CONTRACT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")
_SCOPE_URI_RE = re.compile(r"^scope://[a-z0-9._-]+/[a-z0-9._-]+/[a-z0-9._-]+(?:/[a-z0-9._-]+){0,2}$")
_OUT_OF_SCOPE_MODES = frozenset({"deny", "awaiting_human"})
_ACTIVE_OR_GRACE_STATUSES = ("active", "revoked", "superseded", "expired")

SCHEMA = """
CREATE TABLE IF NOT EXISTS contracts_state (
    contract_id TEXT PRIMARY KEY,
    digest TEXT NOT NULL,
    status TEXT NOT NULL,
    grantor TEXT NOT NULL DEFAULT '',
    parties_json TEXT NOT NULL,
    terms_json TEXT NOT NULL,
    mandate_json TEXT,
    effective_us INTEGER,
    expires_us INTEGER,
    supersedes TEXT,
    revoked_at_us INTEGER,
    updated_at_us INTEGER NOT NULL,
    last_event_id TEXT NOT NULL,
    receipt_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_contracts_state_status_expires
    ON contracts_state(status, expires_us);

CREATE TABLE IF NOT EXISTS contract_usage (
    contract_id TEXT PRIMARY KEY,
    calls_used INTEGER NOT NULL DEFAULT 0,
    mutations_used INTEGER NOT NULL DEFAULT 0,
    window_start_us INTEGER NOT NULL DEFAULT 0,
    window_calls INTEGER NOT NULL DEFAULT 0,
    last_call_us INTEGER NOT NULL DEFAULT 0
);
"""


def _now_us() -> int:
    return int(time.time() * 1_000_000)


def _clean_nonempty_list(raw: Any, label: str, *, allow_empty: bool = False, forbid_star: bool = True) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} must be a list")
    out: list[str] = []
    for item in raw:
        val = str(item).strip()
        if not val:
            continue
        if forbid_star and val in {"*", "*://*", "proc://*"}:
            raise ValueError(f"{label} forbids broad wildcard {val!r}")
        if val not in out:
            out.append(val)
    if not out and not allow_empty:
        raise ValueError(f"{label} must be non-empty")
    return out


def _require_int_floor(label: str, val: Any, floor: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < floor:
        raise ValueError(f"{label} must be an integer >= {floor}")
    return val


def _require_int_range(label: str, val: Any, low: int, high: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (low <= val <= high):
        raise ValueError(f"{label} must be between {low} and {high}")
    return val


def _validate_mandate_header(raw_dict: Mapping[str, Any]) -> tuple[str, str]:
    if str(raw_dict.get("schema") or "").strip() != CONTRACT_MANDATE_SCHEMA:
        raise ValueError(f"mandate schema must be {CONTRACT_MANDATE_SCHEMA!r}")
    contract_id = str(raw_dict.get("contract_id") or "").strip()
    if not _CONTRACT_ID_RE.fullmatch(contract_id):
        raise ValueError("invalid mandate contract_id")
    scope_uri = str(raw_dict.get("scope_uri") or "").strip()
    if not _SCOPE_URI_RE.fullmatch(scope_uri):
        raise ValueError("invalid mandate scope_uri")
    return contract_id, scope_uri


def _normalize_mandate_grantor(raw_dict: Mapping[str, Any]) -> dict[str, Any]:
    grantor_raw = raw_dict.get("grantor")
    if not isinstance(grantor_raw, Mapping):
        raise ValueError("mandate grantor must be an object")
    principal = str(grantor_raw.get("principal") or "").strip()
    issuer = str(grantor_raw.get("issuer") or "").strip()
    if not principal or not issuer or "*" in principal:
        raise ValueError("mandate grantor requires non-empty principal and issuer")
    auth_strength = _clean_nonempty_list(
        grantor_raw.get("auth_strength") or ["personauth_oidc"],
        "grantor.auth_strength",
    )
    return {"principal": principal, "issuer": issuer, "auth_strength": auth_strength}


def _normalize_mandate_time_window(raw_dict: Mapping[str, Any]) -> dict[str, Any]:
    tw = raw_dict.get("time_window")
    if not isinstance(tw, Mapping):
        raise ValueError("mandate time_window must be an object")
    effective = str(tw.get("effective") or "").strip()
    expires = str(tw.get("expires") or "").strip()
    if not effective or not expires:
        raise ValueError("mandate time_window requires effective and expires")
    if parse_utc_us(expires) <= parse_utc_us(effective):
        raise ValueError("mandate expires must follow effective")
    max_step_ttl_s = _require_int_floor("time_window.max_step_ttl_s", tw.get("max_step_ttl_s", 300), 1)
    return {"effective": effective, "expires": expires, "max_step_ttl_s": max_step_ttl_s}


def _normalize_mandate_resources(raw_dict: Mapping[str, Any]) -> dict[str, Any]:
    res = raw_dict.get("resources")
    if not isinstance(res, Mapping):
        raise ValueError("mandate resources must be an object")
    allowed_uris = _clean_nonempty_list(
        res.get("allowed_uri_patterns"), "resources.allowed_uri_patterns", forbid_star=True
    )
    forbidden_uris = _clean_nonempty_list(
        res.get("forbidden_uri_patterns") or [], "resources.forbidden_uri_patterns", allow_empty=True, forbid_star=False
    )
    raw_effects = _clean_nonempty_list(res.get("allowed_effects"), "resources.allowed_effects", forbid_star=True)
    allowed_effects = sorted(e.lower() for e in raw_effects)
    if set(allowed_effects) - VALID_EFFECT_CLASSES:
        raise ValueError(f"invalid resources.allowed_effects: {allowed_effects}")
    raw_placements = _clean_nonempty_list(
        res.get("allowed_placements") or ["local"], "resources.allowed_placements", forbid_star=True
    )
    allowed_placements = sorted(p.lower() for p in raw_placements)
    if set(allowed_placements) - VALID_PLACEMENTS:
        raise ValueError(f"invalid resources.allowed_placements: {allowed_placements}")
    return {
        "allowed_uri_patterns": allowed_uris,
        "forbidden_uri_patterns": forbidden_uris,
        "allowed_effects": allowed_effects,
        "allowed_placements": allowed_placements,
    }


def _normalize_mandate_credentials(raw_dict: Mapping[str, Any]) -> dict[str, Any]:
    creds = raw_dict.get("credentials") or {}
    if not isinstance(creds, Mapping):
        raise ValueError("mandate credentials must be an object")
    raw_refs = _clean_nonempty_list(
        creds.get("allowed_credential_refs") or [], "credentials.allowed_credential_refs", allow_empty=True, forbid_star=True
    )
    cred_refs: list[str] = []
    for ref in raw_refs:
        if "*" in ref:
            raise ValueError(f"credential_ref must not contain wildcards: {ref!r}")
        DataRef(urn=ref, sensitivity="secret")
        cred_refs.append(ref)
    lease_ttl_s = _require_int_range("credentials.lease_ttl_s", creds.get("lease_ttl_s", 120), 1, 3600)
    return {
        "allowed_credential_refs": cred_refs,
        "require_operation_lease": bool(creds.get("require_operation_lease", False)),
        "lease_ttl_s": lease_ttl_s,
    }


def _normalize_mandate_rules(raw_dict: Mapping[str, Any]) -> dict[str, Any]:
    rules = raw_dict.get("rules") or {}
    if not isinstance(rules, Mapping):
        raise ValueError("mandate rules must be an object")
    max_risk_class = str(rules.get("max_risk_class") or "reversible").strip().lower()
    if max_risk_class not in RISK_RANK:
        raise ValueError(f"invalid rules.max_risk_class: {max_risk_class!r}")
    on_out_of_scope = str(rules.get("on_out_of_scope") or "awaiting_human").strip().lower()
    if on_out_of_scope not in _OUT_OF_SCOPE_MODES:
        raise ValueError(f"invalid rules.on_out_of_scope: {on_out_of_scope!r}")
    return {
        "max_risk_class": max_risk_class,
        "max_calls": _require_int_floor("rules.max_calls", rules.get("max_calls", 1), 1),
        "max_mutations": _require_int_floor("rules.max_mutations", rules.get("max_mutations", 0), 0),
        "rate_limit_per_min": _require_int_floor("rules.rate_limit_per_min", rules.get("rate_limit_per_min", 60), 1),
        "max_delegation_depth": _require_int_floor("rules.max_delegation_depth", rules.get("max_delegation_depth", 1), 1),
        "allow_subdelegation": bool(rules.get("allow_subdelegation", False)),
        "require_plan_log_pair": bool(rules.get("require_plan_log_pair", True)),
        "on_out_of_scope": on_out_of_scope,
    }


def normalize_contract_mandate(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize a `uritime.contract-mandate/v1` document (secret-free)."""
    from .approval_receipts import assert_secret_free

    if not isinstance(raw, Mapping):
        raise ValueError("contract mandate must be a mapping")
    raw_dict = dict(raw)
    assert_secret_free(raw_dict, "contract_mandate")

    contract_id, scope_uri = _validate_mandate_header(raw_dict)
    return {
        "schema": CONTRACT_MANDATE_SCHEMA,
        "contract_id": contract_id,
        "scope_uri": scope_uri,
        "grantor": _normalize_mandate_grantor(raw_dict),
        "grantees": _clean_nonempty_list(raw_dict.get("grantees"), "grantees", forbid_star=True),
        "time_window": _normalize_mandate_time_window(raw_dict),
        "resources": _normalize_mandate_resources(raw_dict),
        "credentials": _normalize_mandate_credentials(raw_dict),
        "rules": _normalize_mandate_rules(raw_dict),
    }


def canonical_mandate_bytes(mandate: Mapping[str, Any]) -> bytes:
    """Serialize a normalized contract mandate as canonical compact UTF-8 JSON."""
    normalized = normalize_contract_mandate(mandate)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_mandate_digest(mandate: Mapping[str, Any]) -> str:
    """Compute canonical `sha256:<64hex>` digest for `CONTRACT.digest`."""
    return "sha256:" + hashlib.sha256(canonical_mandate_bytes(mandate)).hexdigest()


def _matches_any(uri: str, patterns: Iterable[str]) -> bool:
    low_uri = uri.lower()
    return any(fnmatch.fnmatchcase(uri, pat) or fnmatch.fnmatchcase(low_uri, pat.lower()) for pat in patterns)


def _is_immutable_owner_only(uri: str) -> bool:
    return _matches_any(uri, IMMUTABLE_FORBIDDEN_URI_PATTERNS)


def project_contract_record(conn: sqlite3.Connection, record: UrtEventRecord) -> None:
    """Update `contracts_state` and `contract_usage` projections inside an open transaction."""
    if record.kind != "contract":
        return
    contract = dict(record.metadata.get("contract") or {})
    contract_id = str(contract["id"])
    digest = str(contract["digest"]).lower()
    existing = conn.execute(
        "SELECT grantor, mandate_json, effective_us, expires_us, supersedes, receipt_id FROM contracts_state WHERE contract_id=?",
        (contract_id,),
    ).fetchone()

    mandate_json: str | None = existing["mandate_json"] if existing else None
    grantor = str(existing["grantor"] if existing else "").strip()
    raw_mandate = record.metadata.get("mandate")
    if isinstance(raw_mandate, Mapping):
        normalized_mandate = normalize_contract_mandate(raw_mandate)
        computed = compute_mandate_digest(normalized_mandate)
        if computed != digest:
            raise ValueError(f"contract mandate digest mismatch: {computed} != {digest}")
        if normalized_mandate["contract_id"] != contract_id:
            raise ValueError("contract mandate contract_id mismatch")
        mandate_json = json.dumps(normalized_mandate, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        grantor = str(normalized_mandate["grantor"]["principal"])

    if not grantor:
        grantor = str(record.metadata.get("grantor") or record.effective_custody.commissioned_by or record.owner_principal or "").strip()

    effective_us = parse_utc_us(contract["effective"]) if contract.get("effective") else (existing["effective_us"] if existing else None)
    expires_us = parse_utc_us(contract["expires"]) if contract.get("expires") else (existing["expires_us"] if existing else None)
    supersedes = contract.get("supersedes") or (existing["supersedes"] if existing else None)
    receipt_id = str(record.metadata.get("receipt_id") or (existing["receipt_id"] if existing and existing["receipt_id"] else "")).strip() or None
    revoked_at_us = record.urt.at_us if record.status == "revoked" else None

    conn.execute(
        """
        INSERT INTO contracts_state(
            contract_id, digest, status, grantor, parties_json, terms_json, mandate_json,
            effective_us, expires_us, supersedes, revoked_at_us, updated_at_us, last_event_id, receipt_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(contract_id) DO UPDATE SET
            digest=excluded.digest,
            status=excluded.status,
            grantor=CASE WHEN excluded.grantor != '' THEN excluded.grantor ELSE contracts_state.grantor END,
            parties_json=excluded.parties_json,
            terms_json=excluded.terms_json,
            mandate_json=COALESCE(excluded.mandate_json, contracts_state.mandate_json),
            effective_us=COALESCE(excluded.effective_us, contracts_state.effective_us),
            expires_us=COALESCE(excluded.expires_us, contracts_state.expires_us),
            supersedes=COALESCE(excluded.supersedes, contracts_state.supersedes),
            revoked_at_us=COALESCE(excluded.revoked_at_us, contracts_state.revoked_at_us),
            updated_at_us=excluded.updated_at_us,
            last_event_id=excluded.last_event_id,
            receipt_id=COALESCE(excluded.receipt_id, contracts_state.receipt_id)
        """,
        (
            contract_id,
            digest,
            record.status,
            grantor,
            json.dumps(list(contract.get("parties") or ()), ensure_ascii=False),
            json.dumps(list(contract.get("terms") or ()), ensure_ascii=False),
            mandate_json,
            effective_us,
            expires_us,
            supersedes,
            revoked_at_us,
            record.urt.at_us,
            record.event_id,
            receipt_id,
        ),
    )
    conn.execute("INSERT OR IGNORE INTO contract_usage(contract_id) VALUES (?)", (contract_id,))
    if record.status == "active" and supersedes:
        conn.execute(
            "UPDATE contracts_state SET status='superseded', updated_at_us=? WHERE contract_id=? AND status='active'",
            (record.urt.at_us, supersedes),
        )


def backfill_contracts(conn: sqlite3.Connection) -> int:
    """Backfill `contracts_state` from historical `kind='contract'` events when projection is empty."""
    has_rows = conn.execute("SELECT 1 FROM contracts_state LIMIT 1").fetchone()
    if has_rows is not None:
        return 0
    rows = conn.execute(
        "SELECT record_json FROM events WHERE kind='contract' ORDER BY at_us, seq"
    ).fetchall()
    if not rows:
        return 0
    from .store import _record_from_json

    count = 0
    for row in rows:
        try:
            rec = _record_from_json(row["record_json"])
        except Exception:
            continue
        project_contract_record(conn, rec)
        count += 1
    return count


def pinned_contract_event_ids(
    conn: sqlite3.Connection,
    *,
    now_us: int,
    audit_grace_us: int = CONTRACT_AUDIT_GRACE_US,
) -> set[str]:
    """Return latest `event_id`s for active contracts or contracts inside their 3-day audit grace."""
    tbl = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='contracts_state'").fetchone()
    if tbl is None:
        return set()
    rows = conn.execute(
        """
        SELECT last_event_id FROM contracts_state
        WHERE (status='active' AND (expires_us IS NULL OR expires_us > ?))
           OR (status IN ('active', 'revoked', 'superseded', 'expired')
               AND (COALESCE(revoked_at_us, expires_us, updated_at_us) + ? > ?))
        """,
        (now_us, audit_grace_us, now_us),
    ).fetchall()
    return {str(r[0]) for r in rows if r[0]}


def _format_contract_row(row: sqlite3.Row) -> dict[str, Any]:
    mandate = json.loads(row["mandate_json"]) if row["mandate_json"] else None
    return {
        "contract_id": row["contract_id"],
        "digest": row["digest"],
        "status": row["status"],
        "grantor": row["grantor"],
        "parties": json.loads(row["parties_json"]),
        "terms": json.loads(row["terms_json"]),
        "mandate": mandate,
        "scope_uri": mandate.get("scope_uri") if isinstance(mandate, dict) else None,
        "effective_us": row["effective_us"],
        "expires_us": row["expires_us"],
        "supersedes": row["supersedes"],
        "revoked_at_us": row["revoked_at_us"],
        "updated_at_us": row["updated_at_us"],
        "last_event_id": row["last_event_id"],
        "receipt_id": row["receipt_id"],
    }


def get_contract_state(conn: sqlite3.Connection, contract_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM contracts_state WHERE contract_id=?", (contract_id.strip(),)).fetchone()
    return _format_contract_row(row) if row is not None else None


def get_contract_usage(conn: sqlite3.Connection, contract_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM contract_usage WHERE contract_id=?", (contract_id.strip(),)).fetchone()
    if row is None:
        return None
    return {
        "contract_id": row["contract_id"],
        "calls_used": int(row["calls_used"]),
        "mutations_used": int(row["mutations_used"]),
        "window_start_us": int(row["window_start_us"]),
        "window_calls": int(row["window_calls"]),
        "last_call_us": int(row["last_call_us"]),
    }


def list_contracts(
    conn: sqlite3.Connection,
    *,
    status: str | None = None,
    grantor: str | None = None,
    grantee: str | None = None,
    scope_uri: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    if grantor:
        clauses.append("grantor = ?")
        params.append(grantor.strip())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM contracts_state {where} ORDER BY updated_at_us DESC LIMIT ?",
        (*params, max(1, min(500, int(limit)))),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        item = _format_contract_row(row)
        if grantee and grantee not in item["parties"]:
            mandate_grantees = (item["mandate"] or {}).get("grantees", [])
            if grantee not in mandate_grantees:
                continue
        if scope_uri and item.get("scope_uri") != scope_uri:
            continue
        out.append(item)
    return out


def validate_subdelegation_attenuation(
    parent: Mapping[str, Any],
    child: Mapping[str, Any],
    *,
    current_depth: int = 1,
    remaining_calls: int | None = None,
    remaining_mutations: int | None = None,
) -> tuple[bool, str, str]:
    """Verify child mandate strictly narrows or equals parent mandate (attenuation-only)."""
    p = normalize_contract_mandate(parent)
    c = normalize_contract_mandate(child)
    if not p["rules"]["allow_subdelegation"]:
        return False, "subdelegation_forbidden", "parent contract forbids subdelegation"
    if current_depth + 1 > p["rules"]["max_delegation_depth"]:
        return False, "subdelegation_depth_exceeded", "max_delegation_depth exceeded"
    if parse_utc_us(c["time_window"]["effective"]) < parse_utc_us(p["time_window"]["effective"]):
        return False, "subdelegation_window_widened", "child effective precedes parent effective"
    if parse_utc_us(c["time_window"]["expires"]) > parse_utc_us(p["time_window"]["expires"]):
        return False, "subdelegation_window_widened", "child expires exceeds parent expires"
    if set(c["resources"]["allowed_effects"]) - set(p["resources"]["allowed_effects"]):
        return False, "subdelegation_effects_widened", "child adds effects absent from parent"
    if set(c["resources"]["allowed_placements"]) - set(p["resources"]["allowed_placements"]):
        return False, "subdelegation_placements_widened", "child adds placements absent from parent"
    if set(c["credentials"]["allowed_credential_refs"]) - set(p["credentials"]["allowed_credential_refs"]):
        return False, "subdelegation_credentials_widened", "child adds credential_refs absent from parent"
    if RISK_RANK[c["rules"]["max_risk_class"]] > RISK_RANK[p["rules"]["max_risk_class"]]:
        return False, "subdelegation_risk_widened", "child max_risk_class exceeds parent"
    if set(p["resources"]["forbidden_uri_patterns"]) - set(c["resources"]["forbidden_uri_patterns"]):
        return False, "subdelegation_forbidden_dropped", "child dropped parent forbidden_uri_patterns"
    for c_pat in c["resources"]["allowed_uri_patterns"]:
        if not any(
            fnmatch.fnmatchcase(c_pat, p_pat) and c_pat.count("*") <= p_pat.count("*")
            for p_pat in p["resources"]["allowed_uri_patterns"]
        ):
            return False, "subdelegation_uri_widened", f"child pattern {c_pat!r} widens parent patterns"
    cap_calls = p["rules"]["max_calls"] if remaining_calls is None else remaining_calls
    cap_mut = p["rules"]["max_mutations"] if remaining_mutations is None else remaining_mutations
    if c["rules"]["max_calls"] > cap_calls or c["rules"]["max_mutations"] > cap_mut:
        return False, "subdelegation_quota_widened", "child quota exceeds remaining parent budget"
    return True, "allowed", "subdelegation attenuation valid"


@dataclass(frozen=True)
class ContractEvaluationResult:
    """Fail-closed evaluation output for one contract-governed execution step."""

    allowed: bool
    reason_code: str
    reason: str
    contract_id: str
    contract_digest: str | None = None
    scope_uri: str | None = None
    awaiting_human: bool = False
    grants_merge_authority: bool = False
    custody: dict[str, Any] | None = None
    usage: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"schema": CONTRACT_EVAL_SCHEMA, **asdict(self)}


def _deny(
    reason_code: str,
    reason: str,
    *,
    contract_id: str,
    contract_digest: str | None = None,
    scope_uri: str | None = None,
    awaiting_human: bool = False,
) -> ContractEvaluationResult:
    return ContractEvaluationResult(
        allowed=False,
        reason_code=reason_code,
        reason=reason,
        contract_id=contract_id,
        contract_digest=contract_digest,
        scope_uri=scope_uri,
        awaiting_human=awaiting_human,
        grants_merge_authority=False,
    )


def _nonempty_stripped(values: Iterable[str]) -> list[str]:
    return [str(v).strip() for v in values if str(v).strip()]


def _load_verified_contract_mandate(
    conn: sqlite3.Connection,
    cid: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str, ContractEvaluationResult | None]:
    state = get_contract_state(conn, cid)
    if state is None:
        return None, None, "", _deny("contract_not_found", f"contract {cid!r} not found", contract_id=cid)
    digest = state["digest"]
    mandate = state.get("mandate")
    if not isinstance(mandate, dict):
        return None, None, digest, _deny(
            "contract_mandate_missing", f"contract {cid!r} lacks mandate document", contract_id=cid, contract_digest=digest
        )
    try:
        norm_mandate = normalize_contract_mandate(mandate)
        computed = compute_mandate_digest(norm_mandate)
    except ValueError as exc:
        return None, None, digest, _deny("contract_mandate_invalid", str(exc), contract_id=cid, contract_digest=digest)
    if computed != digest:
        return None, None, digest, _deny(
            "contract_digest_mismatch", f"computed {computed} != {digest}", contract_id=cid, contract_digest=digest
        )
    return state, norm_mandate, digest, None


def _check_contract_attestation(
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    grantor: str,
    eff_actor: str,
    uri: str,
    eff_norm: str,
    is_mutating: bool,
    tenant: str,
    approval_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
    receipt_verifier: ApprovalReceiptRegistry | None,
    now_us: int | None,
) -> ContractEvaluationResult | None:
    if not grantor or grantor == eff_actor:
        return _deny(
            "contract_self_approval_denied",
            "grantor and executor cannot be the same principal",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    if receipt_verifier is not None and (is_mutating or approval_receipt is not None):
        ver = receipt_verifier.verify_for_request(
            approval_receipt,
            principal=eff_actor,
            uri=uri,
            effect=eff_norm,
            tenant=tenant,
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            consume=False,
            now_us=now_us,
        )
        if not ver.valid:
            return _deny(ver.reason_code, ver.reason, contract_id=cid, contract_digest=digest, scope_uri=scope_uri)
    return None


def _check_contract_window_and_status(
    state: dict[str, Any],
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    cur_us: int,
    revocation_checker: Callable[[str, str | None], bool] | None,
) -> ContractEvaluationResult | None:
    eff_us = parse_utc_us(norm_mandate["time_window"]["effective"])
    exp_us = parse_utc_us(norm_mandate["time_window"]["expires"])
    if cur_us < eff_us - CONTRACT_CLOCK_SKEW_US:
        return _deny(
            "contract_not_yet_effective",
            "contract is not yet effective",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    if cur_us >= exp_us:
        return _deny(
            "contract_expired",
            "contract time window has expired",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    if state["status"] != "active":
        return _deny(
            f"contract_{state['status']}",
            f"contract status is {state['status']!r}",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    if revocation_checker is not None and revocation_checker(cid, state.get("receipt_id")):
        return _deny(
            "contract_revoked",
            "contract was revoked in remote authority store",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    return None


def _check_contract_grantee_and_depth(
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    eff_actor: str,
    chain_list: list[str],
) -> ContractEvaluationResult | None:
    if eff_actor not in norm_mandate["grantees"]:
        return _deny(
            "contract_grantee_denied",
            f"actor {eff_actor!r} not in contract grantees",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    if len(chain_list) > norm_mandate["rules"]["max_delegation_depth"]:
        return _deny(
            "contract_delegation_depth_exceeded",
            "delegation chain exceeds max_delegation_depth",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
        )
    return None


def _check_contract_uri_and_effect_scope(
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    uri: str,
    eff_norm: str,
    on_oos_wait: bool,
) -> ContractEvaluationResult | None:
    if _is_immutable_owner_only(uri):
        return _deny(
            "contract_forbidden_owner_only",
            "owner-only governance/merge action cannot be delegated via CONTRACT",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=False,
        )
    if _matches_any(uri, norm_mandate["resources"]["forbidden_uri_patterns"]):
        return _deny(
            "contract_uri_forbidden",
            f"uri {uri!r} matched contract forbidden_uri_patterns",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    if not _matches_any(uri, norm_mandate["resources"]["allowed_uri_patterns"]):
        code = "contract_out_of_scope_awaiting_human" if on_oos_wait else "contract_uri_not_allowed"
        return _deny(
            code,
            f"uri {uri!r} outside contract allowed_uri_patterns",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    if eff_norm not in norm_mandate["resources"]["allowed_effects"]:
        code = "contract_out_of_scope_awaiting_human" if on_oos_wait else "contract_effect_not_allowed"
        return _deny(
            code,
            f"effect {eff_norm!r} not allowed by contract",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    return None


def _check_contract_placement_risk_creds(
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    placement: str,
    risk_class: str,
    credential_refs: Iterable[str],
    on_oos_wait: bool,
) -> ContractEvaluationResult | None:
    if placement.strip().lower() not in norm_mandate["resources"]["allowed_placements"]:
        return _deny(
            "contract_placement_not_allowed",
            f"placement {placement!r} not allowed",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    req_risk = risk_class.strip().lower()
    if req_risk not in RISK_RANK or RISK_RANK[req_risk] > RISK_RANK[norm_mandate["rules"]["max_risk_class"]]:
        return _deny(
            "contract_risk_exceeded",
            f"risk_class {risk_class!r} exceeds contract max_risk_class",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    cred_list = _nonempty_stripped(credential_refs)
    disallowed_creds = set(cred_list) - set(norm_mandate["credentials"]["allowed_credential_refs"])
    if disallowed_creds:
        code = "contract_out_of_scope_awaiting_human" if on_oos_wait else "contract_credential_forbidden"
        return _deny(
            code,
            f"credential_refs {sorted(disallowed_creds)} outside contract",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    return None


def _evaluate_contract_policy_gates(
    state: dict[str, Any],
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    grantor: str,
    eff_actor: str,
    uri: str,
    eff_norm: str,
    is_mutating: bool,
    placement: str,
    risk_class: str,
    credential_refs: Iterable[str],
    approval_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
    receipt_verifier: ApprovalReceiptRegistry | None,
    revocation_checker: Callable[[str, str | None], bool] | None,
    chain_list: list[str],
    tenant: str,
    cur_us: int,
    now_us: int | None,
    on_oos_wait: bool,
) -> ContractEvaluationResult | None:
    gate_checks = (
        lambda: _check_contract_attestation(
            norm_mandate,
            cid=cid,
            digest=digest,
            scope_uri=scope_uri,
            grantor=grantor,
            eff_actor=eff_actor,
            uri=uri,
            eff_norm=eff_norm,
            is_mutating=is_mutating,
            tenant=tenant,
            approval_receipt=approval_receipt,
            receipt_verifier=receipt_verifier,
            now_us=now_us,
        ),
        lambda: _check_contract_window_and_status(
            state,
            norm_mandate,
            cid=cid,
            digest=digest,
            scope_uri=scope_uri,
            cur_us=cur_us,
            revocation_checker=revocation_checker,
        ),
        lambda: _check_contract_grantee_and_depth(
            norm_mandate,
            cid=cid,
            digest=digest,
            scope_uri=scope_uri,
            eff_actor=eff_actor,
            chain_list=chain_list,
        ),
        lambda: _check_contract_uri_and_effect_scope(
            norm_mandate,
            cid=cid,
            digest=digest,
            scope_uri=scope_uri,
            uri=uri,
            eff_norm=eff_norm,
            on_oos_wait=on_oos_wait,
        ),
        lambda: _check_contract_placement_risk_creds(
            norm_mandate,
            cid=cid,
            digest=digest,
            scope_uri=scope_uri,
            placement=placement,
            risk_class=risk_class,
            credential_refs=credential_refs,
            on_oos_wait=on_oos_wait,
        ),
    )
    for check in gate_checks:
        denial = check()
        if denial is not None:
            return denial
    return None


def _load_contract_usage(conn: sqlite3.Connection, cid: str, cur_us: int) -> dict[str, Any]:
    return get_contract_usage(conn, cid) or {
        "contract_id": cid,
        "calls_used": 0,
        "mutations_used": 0,
        "window_start_us": cur_us,
        "window_calls": 0,
        "last_call_us": 0,
    }


def _record_contract_usage_consumption(
    conn: sqlite3.Connection,
    cid: str,
    usage: dict[str, Any],
    *,
    cur_window_calls: int,
    new_window_start: int,
    cur_us: int,
    is_mutating: bool,
) -> dict[str, Any]:
    new_calls = usage["calls_used"] + 1
    new_mut = usage["mutations_used"] + (1 if is_mutating else 0)
    new_win_calls = cur_window_calls + 1
    conn.execute(
        """
        INSERT INTO contract_usage(contract_id, calls_used, mutations_used, window_start_us, window_calls, last_call_us)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(contract_id) DO UPDATE SET
            calls_used=excluded.calls_used,
            mutations_used=excluded.mutations_used,
            window_start_us=excluded.window_start_us,
            window_calls=excluded.window_calls,
            last_call_us=excluded.last_call_us
        """,
        (cid, new_calls, new_mut, new_window_start, new_win_calls, cur_us),
    )
    conn.commit()
    return {
        "contract_id": cid,
        "calls_used": new_calls,
        "mutations_used": new_mut,
        "window_start_us": new_window_start,
        "window_calls": new_win_calls,
        "last_call_us": cur_us,
    }


def _check_and_record_contract_usage(
    conn: sqlite3.Connection,
    norm_mandate: dict[str, Any],
    *,
    cid: str,
    digest: str,
    scope_uri: str,
    is_mutating: bool,
    cur_us: int,
    on_oos_wait: bool,
    consume: bool,
) -> tuple[dict[str, Any] | None, ContractEvaluationResult | None]:
    usage = _load_contract_usage(conn, cid, cur_us)
    in_same_window = usage["window_start_us"] > 0 and (cur_us - usage["window_start_us"]) < CONTRACT_RATE_WINDOW_US
    cur_window_calls = usage["window_calls"] if in_same_window else 0
    new_window_start = usage["window_start_us"] if in_same_window else cur_us
    if usage["calls_used"] >= norm_mandate["rules"]["max_calls"]:
        return None, _deny(
            "contract_quota_exceeded",
            "contract max_calls exhausted",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    if is_mutating and usage["mutations_used"] >= norm_mandate["rules"]["max_mutations"]:
        return None, _deny(
            "contract_quota_exceeded",
            "contract max_mutations exhausted",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=on_oos_wait,
        )
    if cur_window_calls >= norm_mandate["rules"]["rate_limit_per_min"]:
        return None, _deny(
            "contract_rate_limited",
            "contract rate_limit_per_min exceeded",
            contract_id=cid,
            contract_digest=digest,
            scope_uri=scope_uri,
            awaiting_human=False,
        )
    if consume:
        usage = _record_contract_usage_consumption(
            conn,
            cid,
            usage,
            cur_window_calls=cur_window_calls,
            new_window_start=new_window_start,
            cur_us=cur_us,
            is_mutating=is_mutating,
        )
    return usage, None


def _build_contract_custody(grantor: str, eff_actor: str, chain_list: list[str]) -> dict[str, Any]:
    return {
        "commissioned_by": grantor,
        "delegation_chain": chain_list or [grantor, eff_actor],
        "executed_by": eff_actor,
        "recipients": [eff_actor],
    }


def evaluate_contract_step(
    conn: sqlite3.Connection,
    *,
    contract_id: str,
    actor: str,
    uri: str,
    effect: str = "read",
    placement: str = "local",
    risk_class: str = "reversible",
    credential_refs: Iterable[str] = (),
    approval_receipt: ApprovalReceipt | Mapping[str, Any] | str | None = None,
    receipt_verifier: ApprovalReceiptRegistry | None = None,
    revocation_checker: Callable[[str, str | None], bool] | None = None,
    delegation_chain: Iterable[str] = (),
    tenant: str = "default",
    consume: bool = False,
    now_us: int | None = None,
) -> ContractEvaluationResult:
    """Execute the 8-point fail-closed CONTRACT gate before delegating a step."""
    cid = contract_id.strip()
    state, norm_mandate, digest, load_denial = _load_verified_contract_mandate(conn, cid)
    if load_denial is not None:
        return load_denial
    assert state is not None
    assert norm_mandate is not None
    scope_uri = norm_mandate["scope_uri"]
    grantor = str(norm_mandate["grantor"]["principal"]).strip()
    eff_actor = actor.strip()
    eff_norm = effect.strip().lower()
    is_mutating = eff_norm in MUTATING_EFFECTS or eff_norm == "mutating"
    cur_us = _now_us() if now_us is None else int(now_us)
    on_oos_wait = norm_mandate["rules"]["on_out_of_scope"] == "awaiting_human"
    chain_list = _nonempty_stripped(delegation_chain)

    denial = _evaluate_contract_policy_gates(
        state,
        norm_mandate,
        cid=cid,
        digest=digest,
        scope_uri=scope_uri,
        grantor=grantor,
        eff_actor=eff_actor,
        uri=uri,
        eff_norm=eff_norm,
        is_mutating=is_mutating,
        placement=placement,
        risk_class=risk_class,
        credential_refs=credential_refs,
        approval_receipt=approval_receipt,
        receipt_verifier=receipt_verifier,
        revocation_checker=revocation_checker,
        chain_list=chain_list,
        tenant=tenant,
        cur_us=cur_us,
        now_us=now_us,
        on_oos_wait=on_oos_wait,
    )
    if denial is not None:
        return denial
    usage, usage_denial = _check_and_record_contract_usage(
        conn,
        norm_mandate,
        cid=cid,
        digest=digest,
        scope_uri=scope_uri,
        is_mutating=is_mutating,
        cur_us=cur_us,
        on_oos_wait=on_oos_wait,
        consume=consume,
    )
    if usage_denial is not None:
        return usage_denial
    return ContractEvaluationResult(
        allowed=True,
        reason_code="allowed",
        reason=f"authorized under active contract {cid}",
        contract_id=cid,
        contract_digest=digest,
        scope_uri=scope_uri,
        awaiting_human=False,
        grants_merge_authority=False,
        custody=_build_contract_custody(grantor, eff_actor, chain_list),
        usage=usage,
    )


def _clean_str(*values: Any, default: str = "") -> str:
    for value in values:
        if value:
            text = str(value).strip()
            if text:
                return text
    return default


def _handle_contract_propose(
    facade: Any,
    ctx_resolver: Callable[[Any], Any],
    args: dict[str, Any],
    env: Any,
) -> dict[str, Any]:
    ctx = ctx_resolver(env)
    mandate = normalize_contract_mandate(args.get("mandate") or {})
    cid = mandate["contract_id"]
    digest = compute_mandate_digest(mandate)
    supersedes = _clean_str(args.get("supersedes")) or None
    if get_contract_state(facade.store.conn, cid) is not None:
        raise ValueError(f"contract {cid!r} already exists; use a new id with supersedes")
    now_val = _now_us()
    eff_s = mandate["time_window"]["effective"]
    exp_s = mandate["time_window"]["expires"]
    parties = [mandate["grantor"]["principal"], *mandate["grantees"]]
    terms = [f"urn:uritime:mandate:{cid}", mandate["scope_uri"], *mandate["credentials"]["allowed_credential_refs"]]
    contract_meta: dict[str, Any] = {
        "id": cid, "digest": digest, "parties": parties, "terms": terms, "effective": eff_s, "expires": exp_s,
    }
    if supersedes:
        contract_meta["supersedes"] = supersedes
    rec = UrtEventRecord(
        event_id=f"contract-propose-{hashlib.sha256(f'{cid}|{now_val}'.encode()).hexdigest()[:16]}",
        kind="contract",
        source="contracts",
        urt=UrtTime(at_us=now_val, start_us=parse_utc_us(eff_s), end_us=parse_utc_us(exp_s)),
        uri=OperationUri.parse("proc://uribus/contracts/propose"),
        inputs=(DataRef(urn=f"urn:uritime:mandate:{cid}", digest=digest),),
        status="proposed",
        stage="defined",
        log_type="contract",
        actor=ctx.principal,
        owner_principal=mandate["grantor"]["principal"],
        summary=f"Proposed contract {cid} ({mandate['scope_uri']})",
        metadata={"contract": contract_meta, "mandate": mandate, "grantor": mandate["grantor"]["principal"]},
        custody=Custody(commissioned_by=mandate["grantor"]["principal"], executed_by=ctx.principal),
    )
    facade.store.append(rec)
    return {"ok": True, "contract_id": cid, "digest": digest, "status": "proposed", "event_id": rec.event_id}


def _verify_ratify_receipt(
    facade: Any,
    ctx: Any,
    cid: str,
    mandate: dict[str, Any],
    digest: str,
    args: dict[str, Any],
    env: Any,
) -> Any:
    verifier: ApprovalReceiptRegistry | None = getattr(facade, "receipt_verifier", None)
    if verifier is None:
        raise PermissionError("receipt_verifier is required to ratify a contract")
    ver = verifier.verify_for_request(
        args.get("approval_receipt"),
        principal=_clean_str(args.get("principal"), mandate["grantees"][0]),
        uri=_clean_str(args.get("uri"), mandate["resources"]["allowed_uri_patterns"][0]),
        effect=_clean_str(args.get("effect"), mandate["resources"]["allowed_effects"][0]).lower(),
        tenant=_clean_str(args.get("tenant"), getattr(env, "tenant", None), "default", default="default"),
        contract_id=cid,
        contract_digest=digest,
        scope_uri=mandate["scope_uri"],
        consume=False,
    )
    if not ver.valid or ver.receipt is None:
        raise PermissionError(ver.reason)
    if ver.receipt.approved_by and ver.receipt.approved_by == ctx.principal and ctx.principal in mandate["grantees"]:
        raise PermissionError("self-ratification forbidden")
    return ver.receipt


def _handle_contract_ratify(
    facade: Any,
    ctx_resolver: Callable[[Any], Any],
    args: dict[str, Any],
    env: Any,
) -> dict[str, Any]:
    ctx = ctx_resolver(env)
    cid = _clean_str(args.get("contract_id"))
    if not cid:
        raise ValueError("contract_id is required")
    state = get_contract_state(facade.store.conn, cid)
    if state is None or not isinstance(state.get("mandate"), dict):
        raise ValueError(f"proposed contract {cid!r} not found")
    mandate = normalize_contract_mandate(state["mandate"])
    digest = compute_mandate_digest(mandate)
    receipt = _verify_ratify_receipt(facade, ctx, cid, mandate, digest, args, env)
    now_val = _now_us()
    eff_s = mandate["time_window"]["effective"]
    exp_s = mandate["time_window"]["expires"]
    contract_meta: dict[str, Any] = {
        "id": cid,
        "digest": digest,
        "parties": [mandate["grantor"]["principal"], *mandate["grantees"]],
        "terms": state["terms"],
        "effective": eff_s,
        "expires": exp_s,
    }
    if state.get("supersedes"):
        contract_meta["supersedes"] = state["supersedes"]
    rec = UrtEventRecord(
        event_id=f"contract-ratify-{hashlib.sha256(f'{cid}|{now_val}'.encode()).hexdigest()[:16]}",
        kind="contract",
        source="contracts",
        urt=UrtTime(at_us=now_val, start_us=parse_utc_us(eff_s), end_us=parse_utc_us(exp_s)),
        uri=OperationUri.parse("proc://uribus/contracts/ratify"),
        inputs=(DataRef(urn=f"urn:uritime:mandate:{cid}", digest=digest),),
        outputs=(DataRef(urn=f"urn:tellmesh:receipt:{receipt.receipt_id}"),),
        status="active",
        stage="ratified",
        log_type="contract",
        actor=ctx.principal,
        owner_principal=mandate["grantor"]["principal"],
        summary=f"Ratified contract {cid} via {receipt.receipt_id}",
        metadata={
            "contract": contract_meta,
            "mandate": mandate,
            "grantor": mandate["grantor"]["principal"],
            "receipt_id": receipt.receipt_id,
        },
        custody=Custody(
            commissioned_by=mandate["grantor"]["principal"],
            delegation_chain=(mandate["grantor"]["principal"], ctx.principal),
            executed_by=ctx.principal,
        ),
    )
    facade.store.append(rec)
    return {
        "ok": True,
        "contract_id": cid,
        "digest": digest,
        "status": "active",
        "receipt_id": receipt.receipt_id,
        "event_id": rec.event_id,
    }


def _handle_contract_resolve(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    cid = _clean_str(args.get("contract_id"))
    state = get_contract_state(facade.store.conn, cid)
    usage = get_contract_usage(facade.store.conn, cid) if state is not None else None
    return {"ok": state is not None, "found": state is not None, "contract": state, "usage": usage}


def _handle_contract_verify(
    facade: Any,
    ctx_resolver: Callable[[Any], Any],
    args: dict[str, Any],
    env: Any,
) -> dict[str, Any]:
    ctx = ctx_resolver(env)
    allow_actor_override = not {"admin", "system"}.isdisjoint(ctx.roles)
    eff_actor = str(args["actor"]).strip() if (allow_actor_override and args.get("actor")) else ctx.principal
    res = evaluate_contract_step(
        facade.store.conn,
        contract_id=_clean_str(args.get("contract_id")),
        actor=eff_actor,
        uri=_clean_str(args.get("uri")),
        effect=_clean_str(args.get("effect"), "read", default="read"),
        placement=_clean_str(args.get("placement"), "local", default="local"),
        risk_class=_clean_str(args.get("risk_class"), "reversible", default="reversible"),
        credential_refs=args.get("credential_refs") or (),
        approval_receipt=args.get("approval_receipt"),
        receipt_verifier=getattr(facade, "receipt_verifier", None),
        delegation_chain=args.get("delegation_chain") or (),
        tenant=_clean_str(args.get("tenant"), getattr(env, "tenant", None), "default", default="default"),
        consume=bool(args.get("consume", False)),
    )
    return res.to_dict()


def _handle_contract_revoke(
    facade: Any,
    ctx_resolver: Callable[[Any], Any],
    args: dict[str, Any],
    env: Any,
) -> dict[str, Any]:
    ctx = ctx_resolver(env)
    cid = _clean_str(args.get("contract_id"))
    reason = _clean_str(args.get("reason"), "revoked", default="revoked")[:200]
    state = get_contract_state(facade.store.conn, cid)
    if state is None:
        raise ValueError(f"contract {cid!r} not found")
    if ctx.principal != state["grantor"] and {"admin", "ops", "system"}.isdisjoint(ctx.roles):
        raise PermissionError("only grantor or ops/admin may revoke contract")
    now_val = _now_us()
    contract_meta: dict[str, Any] = {
        "id": cid,
        "digest": state["digest"],
        "parties": state["parties"],
        "terms": state["terms"],
    }
    if state["effective_us"]:
        contract_meta["effective"] = format_utc_us(state["effective_us"])
    if state["expires_us"]:
        contract_meta["expires"] = format_utc_us(state["expires_us"])
    owner = _clean_str(state["grantor"], ctx.principal)
    rec = UrtEventRecord(
        event_id=f"contract-revoke-{hashlib.sha256(f'{cid}|{now_val}'.encode()).hexdigest()[:16]}",
        kind="contract",
        source="contracts",
        urt=UrtTime(at_us=now_val),
        uri=OperationUri.parse("proc://uribus/contracts/revoke"),
        inputs=(DataRef(urn=f"urn:uritime:mandate:{cid}", digest=state["digest"]),),
        status="revoked",
        stage="completed",
        log_type="contract",
        actor=ctx.principal,
        owner_principal=owner,
        summary=f"Revoked contract {cid}: {reason}",
        metadata={"contract": contract_meta, "reason": reason},
        custody=Custody(commissioned_by=owner, executed_by=ctx.principal),
    )
    facade.store.append(rec)
    verifier: ApprovalReceiptRegistry | None = getattr(facade, "receipt_verifier", None)
    if verifier is not None and state.get("receipt_id"):
        verifier.revoke(state["receipt_id"], revoked_by=ctx.principal, reason=reason)
    return {"ok": True, "contract_id": cid, "status": "revoked", "event_id": rec.event_id}


def _handle_contract_list(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    items = list_contracts(
        facade.store.conn,
        status=args.get("status"),
        grantor=args.get("grantor"),
        grantee=args.get("grantee"),
        scope_uri=args.get("scope_uri"),
        limit=int(args.get("limit", 100)),
    )
    return {"ok": True, "count": len(items), "contracts": items}


def _handle_contract_usage(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    cid = _clean_str(args.get("contract_id"))
    state = get_contract_state(facade.store.conn, cid)
    usage = get_contract_usage(facade.store.conn, cid)
    if state is None or usage is None:
        return {"ok": False, "found": False, "contract_id": cid}
    rules = (state.get("mandate") or {}).get("rules", {})
    return {
        "ok": True,
        "found": True,
        "contract_id": cid,
        "status": state["status"],
        "usage": usage,
        "remaining_calls": max(0, int(rules.get("max_calls", 0)) - usage["calls_used"]) if rules else None,
        "remaining_mutations": max(0, int(rules.get("max_mutations", 0)) - usage["mutations_used"]) if rules else None,
    }


def register_contract_handlers(facade: Any, ctx_resolver: Callable[[Any], Any]) -> None:
    """Register `proc://uribus/contracts/{propose,ratify,resolve,verify,revoke,list,usage}` on UriBus."""
    bus = facade.uribus
    read_roles = ("ops", "admin", "system", "assistant", "node")
    write_roles = ("ops", "admin", "system")

    def _propose(args: dict[str, Any], env: Any) -> dict[str, Any]:
        return _handle_contract_propose(facade, ctx_resolver, args, env)

    def _ratify(args: dict[str, Any], env: Any) -> dict[str, Any]:
        return _handle_contract_ratify(facade, ctx_resolver, args, env)

    def _resolve(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        return _handle_contract_resolve(facade, args)

    def _verify(args: dict[str, Any], env: Any) -> dict[str, Any]:
        return _handle_contract_verify(facade, ctx_resolver, args, env)

    def _revoke(args: dict[str, Any], env: Any) -> dict[str, Any]:
        return _handle_contract_revoke(facade, ctx_resolver, args, env)

    def _list(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        return _handle_contract_list(facade, args)

    def _usage(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        return _handle_contract_usage(facade, args)

    specs: tuple[tuple[str, tuple[str, ...], Any], ...] = (
        ("proc://uribus/contracts/propose", write_roles, _propose),
        ("proc://uribus/contracts/ratify", write_roles, _ratify),
        ("proc://uribus/contracts/resolve", read_roles, _resolve),
        ("proc://uribus/contracts/verify", read_roles, _verify),
        ("proc://uribus/contracts/revoke", write_roles, _revoke),
        ("proc://uribus/contracts/list", read_roles, _list),
        ("proc://uribus/contracts/usage", read_roles, _usage),
    )
    for uri, roles, handler in specs:
        bus.register_handler(uri, handler, allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)


__all__ = [
    "CONTRACT_AUDIT_GRACE_US",
    "CONTRACT_CLOCK_SKEW_US",
    "CONTRACT_EVAL_SCHEMA",
    "CONTRACT_MANDATE_SCHEMA",
    "CONTRACT_URIBUS_HANDLERS",
    "ContractEvaluationResult",
    "IMMUTABLE_FORBIDDEN_URI_PATTERNS",
    "RISK_RANK",
    "SCHEMA",
    "backfill_contracts",
    "canonical_mandate_bytes",
    "compute_mandate_digest",
    "evaluate_contract_step",
    "get_contract_state",
    "get_contract_usage",
    "list_contracts",
    "normalize_contract_mandate",
    "pinned_contract_event_ids",
    "project_contract_record",
    "register_contract_handlers",
    "validate_subdelegation_attenuation",
]
