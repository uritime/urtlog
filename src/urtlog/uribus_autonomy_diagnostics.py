"""Read-only UriBus autonomy diagnostics: willman blockers, URTLog eval blockers, and repo audit."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import threading
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

from .evaluation import VALID_FAILURE_CLASSES

AUTONOMY_DIAGNOSTICS_HANDLERS: tuple[str, ...] = (
    "proc://willman/blockers/summary",
    "proc://uribus/eval/blockers",
    "proc://subactor/repo/audit",
)
_REPO_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_DIAG_CODE_RE = re.compile(r"diagnostic:\s*([^\s;]+)")
_REASON_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/#-]*$")
_AHEAD_RE = re.compile(r"\[[^\]]*ahead (\d+)")
_BEHIND_RE = re.compile(r"\[[^\]]*behind (\d+)")
_FAILURE_CLASSES = ("state_corruption", "env_drift", "policy_conflict", "run_deterministic_repair")


class _TtlCache:
    """Bounded thread-safe monotonic TTL cache for read-only diagnostics."""

    def __init__(self, max_entries: int = 32) -> None:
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


def _default_projects_db() -> Path:
    base = Path(os.environ.get("WILLMAN_PROJECT_STATE") or (Path.home() / ".local" / "state" / "willman" / "project-fleet"))
    return base / "projects.sqlite"


def _extract_blocker_reason(message: str) -> str:
    text = str(message or "").strip()
    if not text:
        return "unknown"
    match = _DIAG_CODE_RE.search(text)
    if match:
        return match.group(1)[:96]
    return text.split(";", 1)[0].strip()[:96] or "unknown"


def _handle_willman_blockers(args: dict[str, Any]) -> dict[str, Any]:
    window_seconds = max(60, min(86400, int(args.get("window_seconds", 7200))))
    limit = max(1, min(50, int(args.get("limit", 15))))
    bypass = bool(args.get("bypass_cache", False))
    db_path = _default_projects_db()
    cache_key = ("willman_blockers", str(db_path), window_seconds, limit)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached
    if not db_path.is_file():
        return {
            "schema": "uritime.uribus.willman-blockers/v1", "available": False,
            "window_seconds": window_seconds, "total_blocked": 0,
            "by_reason": [], "by_repository": [], "recent": [],
        }

    cutoff = time.time() - window_seconds
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
            conn.execute("PRAGMA query_only = ON")
            rows = conn.execute(
                "SELECT id, phase, request, message, created FROM jobs "
                "WHERE phase IN ('blocked', 'failed') AND created >= ? ORDER BY created DESC LIMIT 500",
                (cutoff,),
            ).fetchall()
    except sqlite3.Error as exc:
        return {
            "schema": "uritime.uribus.willman-blockers/v1", "available": False,
            "error": str(exc)[:200], "window_seconds": window_seconds, "total_blocked": 0,
            "by_reason": [], "by_repository": [], "recent": [],
        }

    by_reason: Counter[str] = Counter()
    by_repo: Counter[str] = Counter()
    recent: list[dict[str, Any]] = []
    for job_id, phase, req_raw, msg_raw, created in rows:
        repo = "unknown"
        issue_num = None
        if isinstance(req_raw, str) and req_raw:
            try:
                req = json.loads(req_raw)
                sel = req.get("work_selector") if isinstance(req, dict) and isinstance(req.get("work_selector"), dict) else {}
                proj = req.get("project") if isinstance(req, dict) and isinstance(req.get("project"), dict) else {}
                repo = str(sel.get("repository") or proj.get("identity") or "unknown").strip().removeprefix("github.com/") or "unknown"
                if isinstance(sel.get("issue_number"), int) and not isinstance(sel.get("issue_number"), bool):
                    issue_num = sel["issue_number"]
            except ValueError:
                pass
        reason = _extract_blocker_reason(msg_raw or "")
        by_reason[reason] += 1
        if repo != "unknown":
            by_repo[repo] += 1
        if len(recent) < limit:
            recent.append({
                "job_id": str(job_id)[:16], "phase": str(phase), "repository": repo,
                "issue_number": issue_num, "reason": reason, "created": created,
            })

    out = {
        "schema": "uritime.uribus.willman-blockers/v1", "available": True,
        "window_seconds": window_seconds, "total_blocked": len(rows),
        "by_reason": [{"reason": r, "count": c} for r, c in by_reason.most_common(limit)],
        "by_repository": [{"repository": r, "count": c} for r, c in by_repo.most_common(limit)],
        "recent": recent,
    }
    return _CACHE.set(cache_key, out, 5.0)


def _recorded_reason_code(record_json: str | None) -> str | None:
    """Return the bounded reason_code of an evaluation record, if any."""
    if not record_json:
        return None
    try:
        record = json.loads(record_json)
    except (TypeError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    metadata = record.get("metadata")
    raw = record.get("reason_code")
    if isinstance(metadata, dict):
        raw = metadata.get("reason_code") or raw
    text = str(raw or "").strip()
    if not text:
        return None
    # A blocker list is only readable when it holds codes, not sentences: prose
    # records collapse into the "<no reason_code>" bucket instead.
    return text[:120] if _REASON_CODE_RE.match(text) else None


def _recorded_failure_class(record_json: str | None) -> str | None:
    """Return the failure_class the evaluation already recorded, when it is valid.

    The marker list below only knows four classes, so a host-pressure evaluation
    (`transient_infra`) was bucketed as "other" and the blocker view could not be
    used to decide what to fix.
    """
    if not record_json:
        return None
    try:
        record = json.loads(record_json)
    except (TypeError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    metadata = record.get("metadata")
    candidates = [record.get("failure_class")]
    if isinstance(metadata, dict):
        candidates.append(metadata.get("failure_class"))
    for candidate in candidates:
        text = str(candidate or "").strip().lower()
        # `unknown` is a class the producer really recorded ("I could not
        # classify it"). Keeping it separate from "other" (no class at all)
        # is what makes the blocker view readable.
        if text in VALID_FAILURE_CLASSES and text != "none":
            return text
    return None


def _classify_eval_failure(summary: str | None, record_json: str | None) -> str:
    recorded = _recorded_failure_class(record_json)
    if recorded:
        return recorded
    text = f"{summary or ''} {record_json or ''}".lower()
    for marker in _FAILURE_CLASSES:
        if marker in text:
            return marker
    return "other"


def _handle_eval_blockers(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    window_seconds = max(60, min(604800, int(args.get("window_seconds", 86400))))
    limit = max(1, min(100, int(args.get("limit", 25))))
    bypass = bool(args.get("bypass_cache", False))
    db_path = Path(facade.store.db_path)
    cache_key = ("eval_blockers", str(db_path), window_seconds, limit)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    cutoff_us = int((time.time() - window_seconds) * 1_000_000)
    rows: list[tuple[Any, ...]] = []
    if db_path.is_file():
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
            conn.execute("PRAGMA query_only = ON")
            rows = conn.execute(
                "SELECT event_id, repository, summary, record_json, at_us FROM events "
                "WHERE status = 'failed' AND at_us >= ? "
                "AND (event_id LIKE 'eval-%' OR summary LIKE '%run_deterministic_repair%' "
                "OR record_json LIKE '%circuit_breaker%' OR record_json LIKE '%state_corruption%') "
                "ORDER BY seq DESC LIMIT 400",
                (cutoff_us,),
            ).fetchall()

    by_repo: Counter[str] = Counter()
    by_class: Counter[str] = Counter()
    unclassified_reason: Counter[str] = Counter()
    recent: list[dict[str, Any]] = []
    for event_id, repository, summary, record_json, at_us in rows:
        repo = str(repository or "unknown").strip() or "unknown"
        fclass = _classify_eval_failure(summary, record_json)
        by_repo[repo] += 1
        by_class[fclass] += 1
        if fclass in {"unknown", "other"}:
            unclassified_reason[_recorded_reason_code(record_json) or "<no reason_code>"] += 1
        if len(recent) < limit:
            recent.append({
                "event_id": str(event_id), "repository": repo, "failure_class": fclass,
                "summary": str(summary or "")[:160], "at_us": at_us,
            })

    out = {
        "schema": "uritime.uribus.eval-blockers/v1", "window_seconds": window_seconds,
        "total_failed": len(rows),
        "by_repository": [{"repository": r, "count": c} for r, c in by_repo.most_common(limit)],
        "by_failure_class": [{"failure_class": f, "count": c} for f, c in by_class.most_common(limit)],
        # A class the producer could not name is still actionable: name the code.
        "by_unclassified_reason_code": [
            {"reason_code": rc, "count": c} for rc, c in unclassified_reason.most_common(limit)
        ],
        "recent": recent,
    }
    return _CACHE.set(cache_key, out, 5.0)


def _resolve_repo_path(workspace_root: Path, repo: str) -> Path | None:
    org, _, name = repo.partition("/")
    candidates = [workspace_root / org / name]
    if org.lower() == "heyasa":
        candidates.append(workspace_root / "paxlet-com" / name)
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved.is_relative_to(workspace_root) and (resolved / ".git").exists():
            return resolved
    return None


def _default_audit_repos() -> list[str]:
    summary = _handle_willman_blockers({"window_seconds": 86400, "limit": 20})
    seen: list[str] = []
    for item in summary.get("by_repository") or ():
        repo = str(item.get("repository") or "").strip()
        if _REPO_RE.fullmatch(repo) and repo not in seen:
            seen.append(repo)
    raw_env = os.environ.get("HEYASA_AUTONOMY_GITHUB_REPOS", "heyasa/heyasa,heyasa/willman,subactor/onedev-agent,uritime/urtlog")
    for raw in raw_env.split(","):
        repo = raw.strip()
        if _REPO_RE.fullmatch(repo) and repo not in seen:
            seen.append(repo)
    return seen[:12]


def _inspect_one_repo(workspace_root: Path, repo: str) -> dict[str, Any]:
    repo_path = _resolve_repo_path(workspace_root, repo)
    if repo_path is None:
        return {"repository": repo, "present": False, "dirty": False, "dirty_count": 0, "ahead": 0, "behind": 0, "worktree_count": 0, "ticket_worktrees": 0}
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    st = subprocess.run(["git", "-C", str(repo_path), "status", "-sb", "--porcelain"], env=env, capture_output=True, text=True, timeout=3, check=False)
    lines = st.stdout.splitlines() if st.returncode == 0 else []
    header = lines[0] if lines else ""
    ahead = int(m.group(1)) if (m := _AHEAD_RE.search(header)) else 0
    behind = int(m.group(1)) if (m := _BEHIND_RE.search(header)) else 0
    dirty_lines = lines[1:] if len(lines) > 1 else []
    wt = subprocess.run(["git", "-C", str(repo_path), "worktree", "list", "--porcelain"], env=env, capture_output=True, text=True, timeout=3, check=False)
    wt_count = sum(1 for line in wt.stdout.splitlines() if line.startswith("worktree ")) if wt.returncode == 0 else 0
    wt_dir = repo_path / ".worktrees"
    ticket_wts = sum(1 for p in wt_dir.iterdir() if p.is_dir() and p.name.startswith("ticket-")) if wt_dir.is_dir() else 0
    return {
        "repository": repo, "present": True, "path": str(repo_path),
        "dirty": bool(dirty_lines), "dirty_count": len(dirty_lines),
        "ahead": ahead, "behind": behind, "worktree_count": wt_count, "ticket_worktrees": ticket_wts,
    }


def _handle_repo_audit(args: dict[str, Any]) -> dict[str, Any]:
    workspace_root = Path(os.environ.get("HEYASA_WORKSPACE_ROOT") or (Path.home() / "github")).resolve()
    raw_repos = args.get("repositories")
    if raw_repos is None:
        repos = _default_audit_repos()
    else:
        if not isinstance(raw_repos, list) or not raw_repos or len(raw_repos) > 20:
            raise ValueError("repositories must be a non-empty list of at most 20 owner/repo names")
        repos = []
        for entry in raw_repos:
            name = str(entry or "").strip()
            if not _REPO_RE.fullmatch(name) or ".." in name:
                raise ValueError(f"invalid repository name: {name!r}")
            if name not in repos:
                repos.append(name)

    bypass = bool(args.get("bypass_cache", False))
    cache_key = ("repo_audit", str(workspace_root), tuple(repos))
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    audited = [_inspect_one_repo(workspace_root, r) for r in repos]
    out = {
        "schema": "uritime.uribus.repo-audit/v1", "total_count": len(audited),
        "dirty_count": sum(1 for r in audited if r["dirty"]),
        "behind_count": sum(1 for r in audited if r["behind"] > 0),
        "repositories": audited,
    }
    return _CACHE.set(cache_key, out, 15.0)


def register_autonomy_diagnostics_handlers(facade: Any) -> None:
    """Register read-only UriBus autonomy diagnostic summary handlers."""
    bus = facade.uribus
    roles = ("ops", "admin", "system", "assistant", "node")
    bus.register_handler("proc://willman/blockers/summary", lambda a, _e: _handle_willman_blockers(dict(a)), allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)
    bus.register_handler("proc://uribus/eval/blockers", lambda a, _e: _handle_eval_blockers(facade, dict(a)), allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)
    bus.register_handler("proc://subactor/repo/audit", lambda a, _e: _handle_repo_audit(dict(a)), allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)
