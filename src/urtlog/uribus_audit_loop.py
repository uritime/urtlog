"""Bounded loopback runner for periodic 60m/24h UriBus fluctuation audit and conformal recalibration."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import math
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

AUDIT_TICK_SCHEMA = "uritime.urtlog.fluctuation-audit-tick/v1"
_MAX_RESPONSE_BYTES = 1024 * 1024
_FORBIDDEN_PATCH_KEYS = frozenset(
    {
        "scope_uri",
        "safety_floor",
        "grants_authority",
        "bus_grants_authority",
        "grants_merge_authority",
        "grants_lease_authority",
    }
)


def _extract_loopback_port(raw_port: int | None, api_url: str) -> int:
    if raw_port == 0:
        raise ValueError(f"api_url port must be 1..65535: {api_url}")
    port = 80 if raw_port is None else int(raw_port)
    if not 1 <= port <= 65535:
        raise ValueError(f"api_url port out of range: {api_url}")
    return port


def _resolve_loopback_host(hostname: str, api_url: str) -> str:
    raw_host = hostname.strip().lower()
    connect_host = "127.0.0.1" if raw_host == "localhost" else raw_host
    try:
        addr = ipaddress.ip_address(connect_host)
    except ValueError as exc:
        raise ValueError(f"api_url host must be loopback IP or localhost: {api_url}") from exc
    if not addr.is_loopback:
        raise ValueError(f"non-loopback api_url refused: {api_url}")
    return connect_host


def _parse_loopback_url(api_url: str) -> tuple[str, int, str, str]:
    if not isinstance(api_url, str) or not api_url.strip():
        raise ValueError("api_url must be a non-empty string")
    parsed = urlsplit(api_url.strip())
    bad_parts = any(
        [
            parsed.scheme != "http",
            parsed.username is not None,
            parsed.password is not None,
            bool(parsed.fragment),
            bool(parsed.query),
            parsed.hostname is None,
        ]
    )
    if bad_parts or parsed.hostname is None:
        raise ValueError(f"api_url must be a plain loopback HTTP URL: {api_url}")
    port = _extract_loopback_port(parsed.port, api_url)
    connect_host = _resolve_loopback_host(parsed.hostname, api_url)
    authority_host = f"[{connect_host}]" if ":" in connect_host else connect_host
    base_path = parsed.path.rstrip("/")
    canonical_url = f"http://{authority_host}:{port}{base_path}"
    return connect_host, port, base_path, canonical_url


def validate_loopback_api_url(api_url: str) -> str:
    """Validate and canonicalize a loopback-only HTTP base URL for URTLog REST."""
    _, _, _, canonical_url = _parse_loopback_url(api_url)
    return canonical_url


def call_uribus_http(
    api_url: str,
    uri: str,
    args: Mapping[str, Any],
    *,
    actor: str = "urtlog:audit-loop",
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Invoke a UriBus procedure over direct loopback HTTP without proxies or redirects."""
    if isinstance(timeout_seconds, bool) or not math.isfinite(float(timeout_seconds)) or float(timeout_seconds) <= 0:
        raise ValueError("timeout_seconds must be positive and finite")
    connect_host, port, base_path, _ = _parse_loopback_url(api_url)
    body_bytes = json.dumps({"uri": str(uri), "arguments": dict(args)}, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Urtlog-Principal": str(actor or "urtlog:audit-loop"),
        "X-Urtlog-Roles": "assistant,ops",
        "X-Urtlog-Clearance": "internal",
    }
    conn = HTTPConnection(connect_host, port, timeout=float(timeout_seconds))
    try:
        conn.request("POST", f"{base_path}/v1/uribus/call", body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(_MAX_RESPONSE_BYTES + 1)
    except HTTPException as exc:
        raise RuntimeError(f"HTTP error calling {uri}: {exc}") from exc
    finally:
        conn.close()
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise RuntimeError(f"UriBus response exceeded 1 MiB for {uri}")
    if resp.status != 200:
        raise RuntimeError(f"UriBus HTTP {resp.status} for {uri}: {raw.decode('utf-8', errors='replace')[:240]}")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"UriBus response for {uri} must be a JSON object")
    if payload.get("ok") is False:
        raise RuntimeError(f"UriBus rejected {uri}: {payload.get('error') or payload}")
    return payload


def _unwrap_result(response: Mapping[str, Any]) -> dict[str, Any]:
    inner = response.get("result")
    if isinstance(inner, Mapping):
        return dict(inner)
    return dict(response)


def _sanitize_patch(raw_patch: Any) -> dict[str, Any]:
    if not isinstance(raw_patch, Mapping):
        return {}
    return {str(k): v for k, v in raw_patch.items() if str(k) not in _FORBIDDEN_PATCH_KEYS and v is not None}


def _submit_scope_proposals(
    invoke: Callable[[str, dict[str, Any]], dict[str, Any]],
    *,
    scope_uri: str,
    adaptations: Sequence[Any],
    min_drift_events: int,
    drift_events: int,
) -> list[dict[str, Any]]:
    if drift_events < min_drift_events or not adaptations:
        return []
    seen: set[tuple[str, str]] = set()
    submitted: list[dict[str, Any]] = []
    for item in adaptations:
        if not isinstance(item, Mapping):
            continue
        clean_patch = _sanitize_patch(item.get("suggested_patch"))
        if not clean_patch:
            continue
        canon_patch = json.dumps(clean_patch, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        dedup_key = (scope_uri, canon_patch)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        occurrences = max(1, int(item.get("occurrences") or 1))
        kind = str(item.get("kind") or "drift").strip()
        prop_resp = _unwrap_result(
            invoke(
                "proc://uribus/scope/standards/propose",
                {
                    "scope_uri": scope_uri,
                    "patch": clean_patch,
                    "occurrences": occurrences,
                    "rationale": f"Periodic 60m/24h fluctuation audit ({kind})",
                },
            )
        )
        submitted.append(prop_resp)
    return submitted


def _format_triz_guidance_item(code: str, res: Mapping[str, Any]) -> dict[str, Any]:
    item: dict[str, Any] = {
        "code": code,
        "source": res.get("source"),
        "recommended_paradigm": res.get("recommended_paradigm"),
        "principles": list(res.get("principles") or ()),
    }
    for key in ("conformal", "d1_advice", "llm_escalation", "calibration_sample"):
        if res.get(key) is not None:
            item[key] = res[key]
    return item


def _collect_triz_guidance(
    invoke: Callable[[str, dict[str, Any]], dict[str, Any]],
    *,
    scope_uri: str,
    anomalies: Sequence[Mapping[str, Any]],
    max_codes: int = 4,
    triz_consult_d1: bool = False,
    triz_escalate_llm: bool = False,
) -> list[dict[str, Any]]:
    seen_codes: list[str] = []
    for item in anomalies:
        code = str(item.get("code") or "").strip() if isinstance(item, Mapping) else ""
        if code and code not in seen_codes:
            seen_codes.append(code)
        if len(seen_codes) >= max_codes:
            break
    guidance: list[dict[str, Any]] = []
    for code in seen_codes:
        try:
            res = _unwrap_result(
                invoke(
                    "proc://uribus/triz/bridge",
                    {
                        "code": code,
                        "scope_uri": scope_uri,
                        "consult_d1": bool(triz_consult_d1),
                        "escalate_to_llm": bool(triz_escalate_llm),
                    },
                )
            )
            guidance.append(_format_triz_guidance_item(code, res))
        except Exception as exc:  # noqa: BLE001 - fail-open advisory TRIZ enrichment
            guidance.append({"code": code, "status": "fallback", "error": type(exc).__name__})
    return guidance


def _audit_single_scope(
    invoke: Callable[[str, dict[str, Any]], dict[str, Any]],
    *,
    scope_uri: str,
    short_minutes: int,
    long_hours: int,
    min_drift_events: int,
    consult_d1: bool,
    propose_adaptations: bool,
    recalibrate: bool,
    apply_workspace_recalibration: bool,
    bridge_triz: bool = False,
    triz_consult_d1: bool = False,
    triz_escalate_llm: bool = False,
) -> dict[str, Any]:
    audit_res = _unwrap_result(
        invoke(
            "proc://uribus/audit/fluctuations",
            {
                "scope_uri": scope_uri,
                "short_minutes": int(short_minutes),
                "long_hours": int(long_hours),
                "consult_d1": bool(consult_d1),
            },
        )
    )
    drift_events = int(audit_res.get("drift_events") or 0)
    anomalies = list(audit_res.get("anomalies") or ())
    proposals: list[dict[str, Any]] = []
    if propose_adaptations:
        proposals = _submit_scope_proposals(
            invoke,
            scope_uri=scope_uri,
            adaptations=list(audit_res.get("suggested_scope_adaptations") or ()),
            min_drift_events=int(min_drift_events),
            drift_events=drift_events,
        )
    triz_guidance: list[dict[str, Any]] = []
    if bridge_triz and anomalies:
        triz_guidance = _collect_triz_guidance(
            invoke,
            scope_uri=scope_uri,
            anomalies=anomalies,
            triz_consult_d1=triz_consult_d1,
            triz_escalate_llm=triz_escalate_llm,
        )
    recal_res: dict[str, Any] | None = None
    if recalibrate:
        recal_res = _unwrap_result(
            invoke(
                "proc://uribus/conformal/recalibrate",
                {
                    "scope_uri": scope_uri,
                    "apply": bool(apply_workspace_recalibration),
                },
            )
        )
    return {
        "scope_uri": scope_uri,
        "ok": True,
        "drift_events": drift_events,
        "anomalies": anomalies,
        "anomalies_count": len(anomalies),
        "proposals_submitted": len(proposals),
        "proposals": proposals,
        "triz_guidance": triz_guidance,
        "recalibration": recal_res,
    }


def _append_jsonl_line(log_file: Path, record: Mapping[str, Any]) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def run_audit_tick(
    *,
    scope_uris: Sequence[str] = ("default",),
    short_minutes: int = 60,
    long_hours: int = 24,
    min_drift_events: int = 3,
    consult_d1: bool = False,
    propose_adaptations: bool = True,
    recalibrate: bool = True,
    apply_workspace_recalibration: bool = False,
    bridge_triz: bool = False,
    triz_consult_d1: bool = False,
    triz_escalate_llm: bool = False,
    api_url: str = "http://127.0.0.1:18799",
    actor: str = "urtlog:audit-loop",
    timeout_seconds: float = 15.0,
    log_file: Path | None = None,
    caller: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one bounded advisory fluctuation audit and recalibration tick across scopes."""
    canonical_api_url = validate_loopback_api_url(api_url)
    invoke: Callable[[str, dict[str, Any]], dict[str, Any]]
    if caller is not None:
        invoke = caller
    else:
        invoke = lambda uri, payload: call_uribus_http(
            canonical_api_url, uri, payload, actor=actor, timeout_seconds=timeout_seconds
        )

    cleaned_scopes = [str(s).strip() for s in scope_uris if str(s).strip()] or ["default"]
    scope_reports: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    proposals_total = 0
    anomalies_total = 0

    for scope_uri in cleaned_scopes:
        try:
            report = _audit_single_scope(
                invoke,
                scope_uri=scope_uri,
                short_minutes=short_minutes,
                long_hours=long_hours,
                min_drift_events=min_drift_events,
                consult_d1=consult_d1,
                propose_adaptations=propose_adaptations,
                recalibrate=recalibrate,
                apply_workspace_recalibration=apply_workspace_recalibration,
                bridge_triz=bridge_triz,
                triz_consult_d1=triz_consult_d1,
                triz_escalate_llm=triz_escalate_llm,
            )
            proposals_total += int(report["proposals_submitted"])
            anomalies_total += int(report["anomalies_count"])
            scope_reports.append(report)
        except Exception as exc:  # noqa: BLE001 - fail-open per scope
            err_msg = f"{type(exc).__name__}: {exc}"
            errors.append({"scope_uri": scope_uri, "error": err_msg})
            scope_reports.append({"scope_uri": scope_uri, "ok": False, "error": err_msg})

    result: dict[str, Any] = {
        "schema": AUDIT_TICK_SCHEMA,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "api_url": canonical_api_url,
        "authority": "ADVISORY",
        "advisory_only": True,
        "grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
        "scopes": scope_reports,
        "proposals_submitted": proposals_total,
        "anomalies_total": anomalies_total,
        "errors": errors,
        "ok": len(errors) == 0,
    }
    if log_file is not None:
        _append_jsonl_line(Path(log_file), result)
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Periodic loopback UriBus fluctuation audit runner")
    parser.add_argument("--api-url", default="http://127.0.0.1:18799")
    parser.add_argument("--scope-uri", action="append", default=None)
    parser.add_argument("--short-minutes", type=int, default=60)
    parser.add_argument("--long-hours", type=int, default=24)
    parser.add_argument("--min-drift-events", type=int, default=3)
    parser.add_argument("--consult-d1", action="store_true")
    parser.add_argument("--no-propose", action="store_true")
    parser.add_argument("--no-recalibrate", action="store_true")
    parser.add_argument("--apply-workspace-recalibration", action="store_true")
    parser.add_argument("--bridge-triz", action="store_true")
    parser.add_argument("--triz-consult-d1", action="store_true")
    parser.add_argument("--triz-escalate-llm", action="store_true")
    parser.add_argument("--log-file", type=Path, default=None)
    parser.add_argument("--actor", default="urtlog:audit-loop")
    parser.add_argument("--timeout", type=float, default=15.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for executing one bounded UriBus fluctuation audit tick."""
    args = _build_parser().parse_args(argv)
    scopes = tuple(args.scope_uri) if args.scope_uri else ("default",)
    res = run_audit_tick(
        scope_uris=scopes,
        short_minutes=args.short_minutes,
        long_hours=args.long_hours,
        min_drift_events=args.min_drift_events,
        consult_d1=bool(args.consult_d1),
        propose_adaptations=not bool(args.no_propose),
        recalibrate=not bool(args.no_recalibrate),
        apply_workspace_recalibration=bool(args.apply_workspace_recalibration),
        bridge_triz=bool(args.bridge_triz),
        triz_consult_d1=bool(args.triz_consult_d1),
        triz_escalate_llm=bool(args.triz_escalate_llm),
        api_url=args.api_url,
        actor=args.actor,
        timeout_seconds=args.timeout,
        log_file=args.log_file,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
