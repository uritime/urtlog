"""Shared opt-in kernel for host-project urtlog bridges (heyasa, willcore, willgui, willmux, willman).

Every Heyasa-family repository currently carries its own ``urtlog_bridge.py`` with
byte-for-byte copies of the same helpers: state-dir resolution, lazy import,
``/health`` readiness, decision-slice budget clamping and the bounded
``fetch_decision_slice`` trimming loop. This module is the single owner of those
helpers so that host bridges keep only their domain mapping.

Contract (``wellmanifest.logs/urtlog-bridge-profile/v1``):

* opt-in: nothing happens unless ``URTLOG_STATE_DIR`` (or an explicit path) is set;
* advisory: every payload carries ``advisory_only=True`` and ``execution_allowed=False``;
* fail-open for the host: helpers never raise into the calling application;
* bounded: decision slices never exceed ``max_bytes`` UTF-8 bytes (128..1024, default 600).
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

STATE_DIR_ENV = "URTLOG_STATE_DIR"
DEFAULT_MAX_DECISION_SLICE_BYTES = 600
MIN_DECISION_SLICE_BYTES = 128
MAX_DECISION_SLICE_BYTES = 1024

_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def resolve_state_dir(explicit: str | Path | None = None, *, env_var: str = STATE_DIR_ENV) -> Path | None:
    """Return the configured urtlog state directory, or ``None`` when the bridge is disabled."""
    raw = str(explicit).strip() if explicit is not None else os.environ.get(env_var, "").strip()
    return Path(raw) if raw else None


def now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def slug(value: Any, fallback: str = "unknown") -> str:
    cleaned = _SLUG_RE.sub("-", str(value or "").strip().lower()).strip("-")
    return cleaned or fallback


def clamp_slice_budget(max_bytes: Any) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        return DEFAULT_MAX_DECISION_SLICE_BYTES
    return max(MIN_DECISION_SLICE_BYTES, min(max_bytes, MAX_DECISION_SLICE_BYTES))


def json_utf8_size(payload: Mapping[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def bridge_health_summary(
    state_dir: str | Path | None = None,
    *,
    urtlog_importable: bool = True,
) -> dict[str, Any]:
    """Privacy-safe readiness metadata for a host ``/health`` endpoint (no paths, no counts)."""
    configured = resolve_state_dir(state_dir) is not None
    return {
        "advisory_only": True,
        "enabled": configured and urtlog_importable,
        "execution_allowed": False,
        "max_decision_slice_bytes": DEFAULT_MAX_DECISION_SLICE_BYTES,
        "state_dir_configured": configured,
        "urtlog_importable": urtlog_importable,
    }


def _slice_entry(row: Mapping[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "addr": str(row.get("address") or "")[:96],
        "desc": str(row.get("description") or "")[:96],
    }
    rev = str(row.get("revision") or "").strip()
    if rev:
        entry["rev"] = rev[:32]
    meta = row.get("metadata")
    if isinstance(meta, Mapping) and meta.get("status"):
        entry["status"] = str(meta["status"])[:24]
    return entry


def build_decision_slice(
    rows: Iterable[Mapping[str, Any]],
    *,
    urn: str | None = None,
    max_bytes: Any = DEFAULT_MAX_DECISION_SLICE_BYTES,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Trim registry rows into a decision slice that never exceeds the clamped UTF-8 budget.

    ``urn`` isolates the slice to exactly that address (single-entity attention for small
    D1 models). ``extra`` adds host-specific top-level keys (e.g. ``enabled``) that are
    counted against the budget.
    """
    budget = clamp_slice_budget(max_bytes)
    selected = [r for r in rows if not urn or str(r.get("address") or "") == urn]
    items: list[dict[str, Any]] = []
    payload: dict[str, Any] = {
        **dict(extra or {}),
        "advisory_only": True,
        "execution_allowed": False,
        "items": items,
        "max_bytes": budget,
        "mode": "single-urn" if urn else "prefix",
        "truncated": False,
    }
    for row in selected:
        items.append(_slice_entry(row))
        if json_utf8_size(payload) > budget:
            items.pop()
            payload["truncated"] = True
            break
    while items and json_utf8_size(payload) > budget:
        items.pop()
    return payload


def fetch_decision_slice(
    *,
    source: str,
    repository: str,
    urn: str | None = None,
    kind: str | None = None,
    system: str | None = None,
    text: str | None = None,
    max_bytes: Any = DEFAULT_MAX_DECISION_SLICE_BYTES,
    principal: str = "heyasa",
    roles: Iterable[str] = ("assistant",),
    groups: Iterable[str] = ("ops",),
    max_sensitivity: str = "internal",
    state_dir: str | Path | None = None,
    limit: int = 32,
) -> dict[str, Any] | None:
    """Query the UnifiedRegistry and return a bounded slice; ``None`` when disabled or on failure.

    The access context is explicit instead of implied: ``principal`` alone is a label, not an
    identity, so group membership and clearance are separate arguments. The defaults reproduce
    the historical advisory identity (``assistant`` role, ``ops`` group, ``internal``
    clearance) for callers that have not migrated yet, and a caller with its own grant can
    narrow them — ``groups=()`` stops an ``ops``-gated entry from being returned.
    """
    target = resolve_state_dir(state_dir)
    if target is None:
        return None
    from .sdk import UrtClient
    from .security import AccessContext

    ctx = AccessContext(
        principal=principal,
        roles=frozenset(roles),
        groups=frozenset(groups),
        max_sensitivity=max_sensitivity,
    )
    query_kind = "urn" if urn else (kind if kind in {"uri", "url", "urn"} else None)
    try:
        with UrtClient(target, source=source, repository=repository) as client:
            rows = client.registry.search(
                ctx,
                kind=query_kind,
                system=system or None,
                text=urn or text or None,
                only_available=False,
                limit=limit,
            )
    except Exception:  # noqa: BLE001 - advisory lookup must never disrupt the host
        return None
    return build_decision_slice(rows, urn=urn, max_bytes=max_bytes)
