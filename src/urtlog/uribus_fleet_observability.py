"""Phase 2 read-only UriBus observability handlers for LLM routing, Validator, conformance, drift, and registry listing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
import tomllib
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .net_validation import NoRedirect, validate_loopback_url
from .probe_cache import TtlCache

_NoRedirect = NoRedirect
_validate_loopback_url = validate_loopback_url

FLEET_OBSERVABILITY_HANDLERS: tuple[str, ...] = (
    "proc://uribus/llm/providers/status",
    "proc://uribus/validator/status",
    "proc://uribus/wellman/fleet/conformance",
    "proc://uribus/deployment/drift",
    "proc://uribus/registry/list",
)
_DEFAULT_ORGS: tuple[str, ...] = ("heyasa", "uritime", "oqllm", "subactor", "semcod", "wellmanifest")
_ORG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PEM|PASS|AUTH|CREDENTIAL|COOKIE)", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALIDATOR_ALLOWED_ENV_KEYS = frozenset(
    {"VALIDATOR_ROOT", "EXECUTION_PROFILE", "SUBLLM_POLICY_FILE", "VALIDATOR_SCANNER_WORKERS"}
)
_HEALTHY_STATUSES = frozenset({"ok", "healthy", "ready", "up"})
_MAX_HTTP_BYTES = 1024 * 1024


@dataclass(frozen=True)
class _LlmEndpointSpec:
    name: str
    env_var: str
    default_url: str
    health_path: str = "/health"


_LLM_ENDPOINTS: tuple[_LlmEndpointSpec, ...] = (
    _LlmEndpointSpec("subllm_proxy", "SUBLLM_PROXY_URL", "http://127.0.0.1:11435"),
    _LlmEndpointSpec("subllm_cursor_api", "SUBLLM_CURSOR_API_URL", "http://127.0.0.1:11436"),
    _LlmEndpointSpec("oqllm_lan", "OQLLM_SUBLLM_LAN_URL", "http://127.0.0.1:11439"),
)


_CACHE = TtlCache()


def _resolve_bounded_path(raw: Any, default_path: Path, anchor: Path | None = None) -> Path:
    if raw is None or not str(raw).strip():
        resolved = default_path.resolve()
    else:
        resolved = Path(str(raw)).expanduser().resolve()
    if anchor is not None and not resolved.is_relative_to(anchor.resolve()):
        raise ValueError(f"path outside anchor: {resolved}")
    return resolved


def _parse_env_allowlist(path: Path, allowed_keys: frozenset[str]) -> dict[str, str]:
    if not path.is_file():
        return {}
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        key = key.strip()
        if key not in allowed_keys or _SECRET_NAME_RE.search(key):
            continue
        out[key] = raw_val.strip().strip('"').strip("'")
    return out


def _probe_http_json(url: str, health_path: str, timeout_s: float) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    req = urllib.request.Request(f"{url}{health_path}", headers={"Accept": "application/json"}, method="GET")
    started = time.monotonic()
    http_status: int | None = None
    reachable = False
    healthy = False
    summary: dict[str, Any] = {}
    error: str | None = None
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            http_status = int(getattr(resp, "status", 200) or 200)
            raw = resp.read(_MAX_HTTP_BYTES + 1)
        reachable = True
        if len(raw) > _MAX_HTTP_BYTES:
            raise ValueError(f"health response exceeded {_MAX_HTTP_BYTES} bytes")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("health payload must be a JSON object")
        status_val = str(payload.get("status", "ok")).strip().lower()
        healthy = http_status == 200 and payload.get("ok") is not False and status_val in _HEALTHY_STATUSES
        for key in ("status", "version", "ok", "ready"):
            if key in payload:
                summary[key] = payload[key]
    except urllib.error.HTTPError as exc:
        http_status = int(exc.code)
        reachable = True
        error = str(exc)[:240]
        exc.close()
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        error = str(exc)[:240]
    return {
        "url": url,
        "reachable": reachable,
        "healthy": healthy,
        "http_status": http_status,
        "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
        "summary": summary,
        "error": error,
    }


def _handle_llm_providers_status(args: dict[str, Any]) -> dict[str, Any]:
    raw_urls = args.get("urls") or {}
    if not isinstance(raw_urls, dict):
        raise ValueError("urls must be a JSON object")
    timeout_s = max(0.2, min(10.0, float(args.get("timeout_seconds", 3.0))))
    bypass = bool(args.get("bypass_cache", False))
    order_file = _resolve_bounded_path(
        args.get("order_env_file"), Path.home() / ".config/subllm/proxy-cache-runtime/healthy-provider-order.env"
    )
    policy_file = _resolve_bounded_path(
        args.get("policy_file"), Path.home() / ".config/subllm/proxy-cache-runtime/policy.toml"
    )
    validated_urls = {
        spec.name: validate_loopback_url(
            str(raw_urls[spec.name]) if spec.name in raw_urls else (os.environ.get(spec.env_var) or spec.default_url)
        )
        for spec in _LLM_ENDPOINTS
    }
    cache_key = ("llm_providers_status", tuple(sorted(validated_urls.items())), str(order_file), str(policy_file))
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    with ThreadPoolExecutor(max_workers=len(_LLM_ENDPOINTS)) as pool:
        probes = list(pool.map(lambda s: _probe_http_json(validated_urls[s.name], s.health_path, timeout_s), _LLM_ENDPOINTS))
    services = {spec.name: {"service": spec.name, **probe} for spec, probe in zip(_LLM_ENDPOINTS, probes)}

    env_order = _parse_env_allowlist(order_file, frozenset({"SUBLLM_PROVIDER_ORDER"}))
    raw_order = env_order.get("SUBLLM_PROVIDER_ORDER", "")
    provider_order = [item.strip() for item in raw_order.split(",") if item.strip()]

    policy_providers: dict[str, dict[str, Any]] = {}
    if policy_file.is_file():
        with policy_file.open("rb") as handle:
            parsed = tomllib.load(handle)
        raw_providers = parsed.get("providers") or {}
        if isinstance(raw_providers, dict):
            for name, cfg in raw_providers.items():
                if not isinstance(cfg, dict):
                    continue
                policy_providers[str(name)] = {
                    "enabled": bool(cfg.get("enabled", True)),
                    "priority": cfg.get("priority"),
                    "model": cfg.get("model") or cfg.get("default_model"),
                }

    out = {
        "schema": "uritime.uribus.llm-providers-status/v1",
        "services": services,
        "healthy_count": sum(1 for item in services.values() if item["healthy"]),
        "total_count": len(services),
        "all_healthy": bool(services) and all(item["healthy"] for item in services.values()),
        "provider_order": provider_order,
        "primary_provider": provider_order[0] if provider_order else None,
        "policy_providers": policy_providers,
    }
    return _CACHE.set(cache_key, out, 5.0)


def _handle_validator_status(args: dict[str, Any]) -> dict[str, Any]:
    limit = max(1, min(100, int(args.get("limit", 20))))
    bypass = bool(args.get("bypass_cache", False))
    env_file = _resolve_bounded_path(args.get("env_file"), Path.home() / ".config/subactor/local-validator.env")
    receipts_dir = _resolve_bounded_path(args.get("receipts_dir"), Path.home() / ".local/state/subactor/validator-receipts")
    cache_key = ("validator_status", str(env_file), str(receipts_dir), limit)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    cfg = _parse_env_allowlist(env_file, _VALIDATOR_ALLOWED_ENV_KEYS)
    validator_root = cfg.get("VALIDATOR_ROOT") or None
    active_release = Path(validator_root).name if validator_root else None

    recent: list[dict[str, Any]] = []
    counts = {"merged": 0, "approved": 0, "blocked": 0, "denied": 0, "busy_count": 0, "semantic_unavailable_count": 0}
    if receipts_dir.is_dir():
        candidates: list[tuple[float, Path]] = []
        for entry in receipts_dir.iterdir():
            report_path = entry / "validator-direct-pr-report.json"
            if entry.is_dir() and report_path.is_file():
                try:
                    candidates.append((report_path.stat().st_mtime, report_path))
                except OSError:
                    continue
        candidates.sort(key=lambda item: item[0], reverse=True)
        for _mtime, report_path in candidates[:limit]:
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            status = str(data.get("status") or "").lower()
            error_code = data.get("error")
            reasons = [str(r) for r in (data.get("reasons") or [])]
            if data.get("merged") is True or status == "merged":
                counts["merged"] += 1
            elif status == "approved":
                counts["approved"] += 1
            elif status == "blocked":
                counts["blocked"] += 1
            elif status == "denied":
                counts["denied"] += 1
            if error_code == "PUBLICATION_REPOSITORY_BUSY" or "PUBLICATION_REPOSITORY_BUSY" in reasons:
                counts["busy_count"] += 1
            if error_code == "SEMANTIC_REVIEW_UNAVAILABLE" or "SEMANTIC_REVIEW_UNAVAILABLE" in reasons:
                counts["semantic_unavailable_count"] += 1
            recent.append(
                {
                    "repository": data.get("repository"),
                    "pull_request": data.get("pull_request"),
                    "ticket": data.get("ticket"),
                    "status": data.get("status"),
                    "merged": bool(data.get("merged")),
                    "llm_verdict": data.get("llm_verdict"),
                    "error": error_code,
                    "reasons": reasons,
                }
            )

    out = {
        "schema": "uritime.uribus.validator-status/v1",
        "active_release": active_release,
        "validator_root": validator_root,
        "execution_profile": cfg.get("EXECUTION_PROFILE"),
        "policy_file": cfg.get("SUBLLM_POLICY_FILE"),
        "receipt_count": len(recent),
        "counts": counts,
        "recent_receipts": recent,
    }
    return _CACHE.set(cache_key, out, 5.0)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_adoption_drift(repo_dir: Path) -> tuple[str | None, bool]:
    adoption_path = repo_dir / ".governance/standard-adoption.json"
    manifest_path = repo_dir / ".governance/manifest.json"
    if not adoption_path.is_file() or not manifest_path.is_file():
        return None, False
    try:
        adoption = json.loads(adoption_path.read_text(encoding="utf-8"))
        manifest_sha = _sha256_file(manifest_path)
    except (OSError, json.JSONDecodeError):
        return None, False
    mode = str(adoption.get("mode") or "") or None
    for record in adoption.get("adoptions") or []:
        if not isinstance(record, dict):
            continue
        for art in (record.get("artifacts") or []) + (record.get("projections") or []):
            if isinstance(art, dict) and art.get("target") == ".governance/manifest.json":
                expected = str(art.get("sha256") or "").lower()
                if not _SHA256_RE.fullmatch(expected) or expected != manifest_sha:
                    return mode, True
    return mode, False


def _handle_wellman_fleet_conformance(args: dict[str, Any]) -> dict[str, Any]:
    workspace_root = _resolve_bounded_path(
        args.get("workspace_root"), Path(os.environ.get("HEYASA_WORKSPACE_ROOT") or (Path.home() / "github"))
    )
    limit = max(1, min(200, int(args.get("limit", 100))))
    bypass = bool(args.get("bypass_cache", False))
    raw_orgs = args.get("orgs")
    if raw_orgs is None:
        orgs = list(_DEFAULT_ORGS)
    else:
        if not isinstance(raw_orgs, list) or not raw_orgs:
            raise ValueError("orgs must be a non-empty list")
        orgs = []
        for entry in raw_orgs:
            org = str(entry or "").strip()
            if not _ORG_RE.fullmatch(org) or ".." in org:
                raise ValueError(f"invalid org name: {org!r}")
            if org not in orgs:
                orgs.append(org)

    cache_key = ("wellman_fleet_conformance", str(workspace_root), tuple(orgs), limit)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    repos: list[dict[str, Any]] = []
    missing_repos: list[str] = []
    drifted_repos: list[str] = []
    adopted_count = 0
    auto_pull_count = 0

    for org in orgs:
        org_dir = workspace_root / org
        if not org_dir.is_dir():
            continue
        for repo_dir in sorted(org_dir.iterdir()):
            if len(repos) >= limit:
                break
            if not repo_dir.is_dir() or not (repo_dir / ".git").exists():
                continue
            slug = f"{org}/{repo_dir.name}"
            dep_path = repo_dir / "deployment.json"
            has_dep = dep_path.is_file()
            auto_pull = False
            if has_dep:
                adopted_count += 1
                try:
                    dep = json.loads(dep_path.read_text(encoding="utf-8"))
                    auto = dep.get("automation") if isinstance(dep, dict) else None
                    auto_pull = (
                        isinstance(dep, dict)
                        and dep.get("schema") == "wellmanifest.deployment/v1"
                        and isinstance(auto, dict)
                        and auto.get("mode") == "auto-update-pull"
                        and auto.get("requireValidatorAttestation") is True
                    )
                except (OSError, json.JSONDecodeError):
                    auto_pull = False
                if auto_pull:
                    auto_pull_count += 1
            else:
                missing_repos.append(slug)

            std_ver: str | None = None
            manifest_path = repo_dir / ".governance/manifest.json"
            if manifest_path.is_file():
                try:
                    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                    std_ver = (m_data.get("standard") or {}).get("version")
                except (OSError, json.JSONDecodeError):
                    std_ver = None
            adoption_mode, projection_drift = _check_adoption_drift(repo_dir)
            if projection_drift:
                drifted_repos.append(slug)
            repos.append(
                {
                    "repository": slug,
                    "has_deployment_json": has_dep,
                    "auto_update_pull": auto_pull,
                    "standard_version": std_ver,
                    "adoption_mode": adoption_mode,
                    "projection_drift": projection_drift,
                }
            )

    out = {
        "schema": "uritime.uribus.wellman-fleet-conformance/v1",
        "total_repos": len(repos),
        "deployment_adopted_count": adopted_count,
        "deployment_missing_count": len(missing_repos),
        "auto_update_pull_count": auto_pull_count,
        "projection_drift_count": len(drifted_repos),
        "missing_repos": missing_repos,
        "drifted_repos": drifted_repos,
        "repositories": repos,
    }
    return _CACHE.set(cache_key, out, 15.0)


def _parse_deployment_drift_args(
    args: dict[str, Any],
) -> tuple[bool, Path, Path, Path, Path, Path, list[Any]]:
    bypass = bool(args.get("bypass_cache", False))
    prod_cfg = _resolve_bounded_path(
        args.get("production_config"), Path.home() / ".config/heyasa-lab/production-20261116/production.json"
    )
    prod_status = _resolve_bounded_path(
        args.get("production_status"), Path.home() / ".config/heyasa-lab/production-20261116/production.json.status.json"
    )
    val_env = _resolve_bounded_path(args.get("validator_env"), Path.home() / ".config/subactor/local-validator.env")
    val_releases_dir = _resolve_bounded_path(
        args.get("validator_releases_dir"), Path.home() / ".local/share/subactor/local-validator/releases"
    )
    workspace_root = _resolve_bounded_path(
        args.get("workspace_root"), Path(os.environ.get("HEYASA_WORKSPACE_ROOT") or (Path.home() / "github"))
    )
    raw_repos = args.get("repositories") or []
    if not isinstance(raw_repos, list) or len(raw_repos) > 20:
        raise ValueError("repositories must be a list of at most 20 owner/repo names")
    return bypass, prod_cfg, prod_status, val_env, val_releases_dir, workspace_root, raw_repos


def _inspect_production_update(prod_cfg: Path, prod_status: Path) -> dict[str, Any]:
    prod_mode: str | None = None
    unsafe_perms = False
    if prod_cfg.exists():
        mode_bits = prod_cfg.stat().st_mode & 0o777
        prod_mode = f"{mode_bits:04o}"
        unsafe_perms = (mode_bits & 0o077) != 0

    status_payload: dict[str, Any] = {}
    if prod_status.is_file():
        try:
            loaded = json.loads(prod_status.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                status_payload = {
                    k: loaded.get(k) for k in ("phase", "code", "error", "consecutiveFailures", "updatedAt")
                }
        except (OSError, json.JSONDecodeError):
            status_payload = {"phase": "unreadable"}
    return {
        "config_exists": prod_cfg.exists(),
        "config_mode": prod_mode,
        "unsafe_permissions": unsafe_perms,
        "status": status_payload,
    }


def _inspect_validator_release_drift(val_env: Path, val_releases_dir: Path) -> dict[str, Any]:
    cfg = _parse_env_allowlist(val_env, frozenset({"VALIDATOR_ROOT"}))
    active_rel = Path(cfg["VALIDATOR_ROOT"]).name if cfg.get("VALIDATOR_ROOT") else None
    newest_rel: str | None = None
    if val_releases_dir.is_dir():
        dirs = [p for p in val_releases_dir.iterdir() if p.is_dir()]
        if dirs:
            dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            newest_rel = dirs[0].name
    return {
        "active_release": active_rel,
        "newest_release": newest_rel,
        "release_drift": bool(active_rel and newest_rel and active_rel != newest_rel),
    }


def _parse_repo_drift_dir(entry: Any, workspace_root: Path) -> tuple[str, Path, Path] | None:
    slug = str(entry or "").strip()
    if "/" not in slug or ".." in slug:
        return None
    org, name = slug.split("/", 1)
    if not (_ORG_RE.fullmatch(org) and _ORG_RE.fullmatch(name)):
        return None
    rdir = workspace_root / org / name
    dep_path = rdir / "deployment.json"
    if not rdir.is_dir() or not dep_path.is_file():
        return None
    return slug, rdir, dep_path


def _read_declared_deployment_revision(dep_path: Path) -> str | None:
    try:
        return (json.loads(dep_path.read_text(encoding="utf-8")).get("source") or {}).get("revision")
    except (OSError, json.JSONDecodeError):
        return None


def _inspect_single_repo_drift(entry: Any, workspace_root: Path) -> dict[str, Any] | None:
    parsed = _parse_repo_drift_dir(entry, workspace_root)
    if parsed is None:
        return None
    slug, rdir, dep_path = parsed
    declared_rev = _read_declared_deployment_revision(dep_path)
    head_proc = subprocess.run(
        ["git", "-C", str(rdir), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=2, check=False
    )
    head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else None
    return {
        "repository": slug,
        "declared_revision": declared_rev,
        "head_revision": head_sha,
        "drifted": bool(declared_rev and head_sha and declared_rev != head_sha),
    }


def _collect_repo_drift(raw_repos: list[Any], workspace_root: Path) -> list[dict[str, Any]]:
    repo_drift: list[dict[str, Any]] = []
    for entry in raw_repos:
        if (item := _inspect_single_repo_drift(entry, workspace_root)) is not None:
            repo_drift.append(item)
    return repo_drift


def _handle_deployment_drift(args: dict[str, Any]) -> dict[str, Any]:
    bypass, prod_cfg, prod_status, val_env, val_releases_dir, workspace_root, raw_repos = _parse_deployment_drift_args(args)
    cache_key = ("deployment_drift", str(prod_cfg), str(val_env), str(val_releases_dir), tuple(map(str, raw_repos)))
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    repo_drift = _collect_repo_drift(raw_repos, workspace_root)
    out = {
        "schema": "uritime.uribus.deployment-drift/v1",
        "production_update": _inspect_production_update(prod_cfg, prod_status),
        "validator": _inspect_validator_release_drift(val_env, val_releases_dir),
        "repositories": repo_drift,
        "repository_drift_count": sum(item["drifted"] for item in repo_drift),
    }
    return _CACHE.set(cache_key, out, 15.0)


def _handle_registry_list(facade: Any, args: dict[str, Any]) -> dict[str, Any]:
    prefix = str(args.get("prefix") or "").strip()
    family = str(args.get("family") or "").strip().lower()
    bus = facade.uribus
    all_patterns = list(bus.handler_patterns())

    filtered = all_patterns
    if prefix:
        filtered = [uri for uri in filtered if uri.startswith(prefix)]
    if family:
        filtered = [
            uri for uri in filtered if uri.startswith(f"proc://uribus/{family}/") or uri.startswith(f"proc://{family}/")
        ]
    return {
        "schema": "uritime.uribus.registry-list/v1",
        "total_count": len(all_patterns),
        "count": len(filtered),
        "handlers": filtered,
    }


def register_fleet_observability_handlers(facade: Any) -> None:
    """Register Phase 2 read-only UriBus fleet, LLM, validator, drift, and registry-list handlers."""
    bus = facade.uribus
    roles = ("ops", "admin", "system", "assistant", "node")
    bus.register_handler(
        "proc://uribus/llm/providers/status",
        lambda a, _e: _handle_llm_providers_status(dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/validator/status",
        lambda a, _e: _handle_validator_status(dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/wellman/fleet/conformance",
        lambda a, _e: _handle_wellman_fleet_conformance(dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/deployment/drift",
        lambda a, _e: _handle_deployment_drift(dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/registry/list",
        lambda a, _e: _handle_registry_list(facade, dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
