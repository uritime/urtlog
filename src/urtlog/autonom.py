"""Project a native Autonom observer snapshot into canonical, replayable journal records."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import re
from typing import Any

from .dsl import OperationUri, UrtEventRecord, UrtTime, parse_utc_us


def _digest(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def adapt_autonom_cycle(
    cycle: dict[str, Any], *, principal: str = "autonom",
) -> list[UrtEventRecord]:
    """Read subactor.autonom-cycle/v1 as produced in last-cycle.json.

    Expose probe identifiers and result counts. Raw command output, exception
    text, hostnames and paths are not part of the projected journal payload.
    """
    if not isinstance(cycle, dict) or cycle.get("schema") != "subactor.autonom-cycle/v1":
        raise ValueError("expected subactor.autonom-cycle/v1")
    if not all(isinstance(cycle.get(k), str) and cycle[k].strip() for k in ("observed_at", "host", "program")):
        raise ValueError("incomplete Autonom observer identity or timestamp")
    at = UrtTime(at_us=parse_utc_us(cycle["observed_at"]))
    results, drift = cycle.get("results"), cycle.get("drift")
    if not isinstance(results, list) or not isinstance(drift, list):
        raise ValueError("expected Autonom results and drift arrays")

    # The native clock has second precision. Two different snapshots can share a timestamp.
    run = "autonom-cycle-" + _digest(cycle)
    common = dict(kind="log", source="autonom", repository="subactor/autonom",
                  actor="subactor:autonom", owner_principal=principal, run_id=run, urt=at)
    findings = []
    seen = set()
    counts = Counter()
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("id"), str) or not result["id"]:
            raise ValueError("missing Autonom probe id")
        probe = result["id"]
        if probe in seen:
            raise ValueError("duplicate Autonom probe id")
        seen.add(probe)
        violations, ok, error = result.get("violations"), result.get("ok"), result.get("error")
        if not isinstance(violations, list) or type(ok) is not bool or (error is not None and not isinstance(error, str)):
            raise ValueError("invalid Autonom probe outcome")
        if ok != (error is None and not violations):
            raise ValueError("inconsistent Autonom probe outcome")
        if ok:
            counts["healthy"] += 1
            continue
        unreadable = error is not None
        reason = "probe_unreadable" if unreadable else "expectation_violated"
        counts[reason] += 1
        label = probe if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", probe) else "probe-" + _digest(probe)
        findings.append(UrtEventRecord(
            **common, event_id="autonom-probe-" + _digest([run, probe]), causation_id=run,
            uri=OperationUri.parse(f"proc://subactor/autonom/probe/{label}"),
            status="unknown" if unreadable else "failed", summary=f"{label}: {reason}",
            metadata={"probe": label, "failure_code": reason, "violations": len(violations)},
        ))
    status = "succeeded"
    if counts["expectation_violated"]:
        status = "failed"
    elif counts["probe_unreadable"] or not results:
        status = "unknown"
    summary = UrtEventRecord(
        **common, event_id=run, uri=OperationUri.parse("proc://subactor/autonom/cycle/v1"),
        status=status, summary=f"Autonom cycle: {len(results)} probes, {len(findings)} findings",
        metadata={"probes": len(results), "healthy": counts["healthy"], "drifted": len(drift),
                  "violating": counts["expectation_violated"], "probe_unreadable": counts["probe_unreadable"]},
    )
    return [summary, *findings]
