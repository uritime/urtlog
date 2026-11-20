"""Fail-closed dual-mode executor: runs due `PLAN` UrtEventRecords and emits causal `LOG` UrtEventRecords.

Proves and enforces that the exact same `UrtEventRecord` (`URT x URI x URN_IN x URN_OUT`) schema works
simultaneously for:
1. Temporal planning (`kind="intent"`, `status="planned"`), with DAG ordering via `URN_OUT -> URN_IN`,
   temporal readiness (`at_us <= now_us`), deadline/misfire expiration (`end_us < now_us`), and recurring
   `step_seconds > 0` materialization.
2. Temporal execution logging (`kind="log"`, `status="started"|"succeeded"|"failed"|"canceled"`), with
   content-addressed `UrnVault` I/O (`ni:///sha-256;...`), strict ACLs, explicit effect boundaries
   (dockuri/paxlet/taskand style — zero ambient authority), and idempotent replay protection.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from typing import Any

from .adapters import PolyglotUriCatalog, ResolvedCapability
from .dsl import DataRef, UrtEventRecord, UrtTime, format_utc_us
from .security import AccessContext, AccessDeniedError, UrnVault
from .store import UrtLogStore


def _derived_event_id(prefix: str, parts: dict[str, Any]) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(raw).hexdigest()[:16]}"


class UrtExecutor:
    """Execute due `PLAN` records from `UrtLogStore` through `PolyglotUriCatalog` & `UrnVault`."""

    def __init__(
        self,
        store: UrtLogStore,
        vault: UrnVault,
        catalog: PolyglotUriCatalog,
        *,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        subprocess_timeout_s: float = 10.0,
    ) -> None:
        self.store = store
        self.vault = vault
        self.catalog = catalog
        self.allowed_effects = frozenset(e.lower() for e in allowed_effects)
        self.subprocess_timeout_s = float(subprocess_timeout_s)

    def _emit_log(
        self,
        plan: UrtEventRecord,
        ctx: AccessContext,
        *,
        status: str,
        start_us: int,
        end_us: int | None = None,
        inputs: tuple[DataRef, ...] | None = None,
        outputs: tuple[DataRef, ...] | None = None,
        summary: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> UrtEventRecord:
        urt = (
            UrtTime(at_us=start_us, start_us=start_us, end_us=end_us, tzid=plan.urt.tzid)
            if end_us is not None and end_us > start_us
            else UrtTime(at_us=start_us, tzid=plan.urt.tzid)
        )
        rec = UrtEventRecord(
            event_id=_derived_event_id(
                "exec",
                {"plan": plan.event_id, "status": status, "at": start_us, "summary": summary},
            ),
            kind="log",
            source=plan.source,
            urt=urt,
            uri=plan.uri,
            inputs=inputs if inputs is not None else tuple(
                DataRef(urn=r.urn, role=r.role, digest=r.digest, sensitivity=r.sensitivity, planned=False)
                for r in plan.inputs
            ),
            outputs=outputs if outputs is not None else tuple(
                DataRef(urn=r.urn, role=r.role, digest=r.digest, sensitivity=r.sensitivity, planned=False)
                for r in plan.outputs
            ),
            status=status,
            repository=plan.repository,
            actor=ctx.principal,
            sensitivity=plan.sensitivity,
            owner_principal=plan.owner_principal or ctx.principal,
            causation_id=plan.event_id,
            summary=summary or plan.summary,
            metadata={**plan.metadata, **(metadata or {})},
        )
        self.store.append(rec)
        return rec

    def _invoke_capability(
        self,
        cap: ResolvedCapability,
        plan: UrtEventRecord,
        decoded_inputs: dict[str, Any],
        raw_inputs: dict[str, bytes],
    ) -> Any:
        payload_ctx: dict[str, Any] = {
            "uri": plan.uri.raw,
            "params": dict(plan.uri.params),
            "inputs": decoded_inputs,
            "outputs": [r.urn for r in plan.outputs],
            "repository": plan.repository,
        }
        if cap.handler is not None:
            return cap.handler(payload_ctx, raw_inputs)

        if cap.entrypoint is None or not cap.entrypoint.is_file():
            raise RuntimeError(f"capability '{cap.uri}' has neither in-process handler nor existing entrypoint")

        # Prepare JSON stdin payload: for single-input Paxlet/dockuri actions, pass the primary JSON object directly
        # when it is a dict (matching `paxlet/0.1` examples like `hello.py`), merging URI params without clobbering.
        if len(decoded_inputs) == 1:
            only_val = next(iter(decoded_inputs.values()))
            stdin_obj = {**plan.uri.params, **only_val} if isinstance(only_val, dict) else {"value": only_val, **plan.uri.params}
        elif decoded_inputs:
            stdin_obj = payload_ctx
        else:
            stdin_obj = dict(plan.uri.params)

        if cap.language == "python":
            cmd = [sys.executable, str(cap.entrypoint)]
        elif cap.language == "node":
            cmd = ["node", str(cap.entrypoint)]
        elif cap.language == "shell":
            cmd = ["bash", str(cap.entrypoint)]
        else:
            raise RuntimeError(f"unsupported subprocess language '{cap.language}' for '{cap.uri}'")

        proc = subprocess.run(
            cmd,
            input=json.dumps(stdin_obj, sort_keys=True, ensure_ascii=False).encode("utf-8"),
            capture_output=True,
            timeout=self.subprocess_timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip() or f"exit code {proc.returncode}"
            raise RuntimeError(f"capability '{cap.uri}' failed: {err}")
        out_text = proc.stdout.decode("utf-8", errors="replace").strip()
        if not out_text:
            return {}
        try:
            return json.loads(out_text)
        except json.JSONDecodeError:
            return {"stdout": out_text}

    def _materialize_next_occurrence(self, plan: UrtEventRecord, succeeded_log: UrtEventRecord) -> UrtEventRecord:
        step_us = int(plan.urt.step_seconds) * 1_000_000
        next_at_us = plan.urt.at_us + step_us
        next_start_us = (plan.urt.start_us + step_us) if plan.urt.start_us is not None else None
        next_end_us = (plan.urt.end_us + step_us) if plan.urt.end_us is not None else None
        next_urt = UrtTime(
            at_us=next_at_us,
            start_us=next_start_us,
            end_us=next_end_us,
            step_seconds=plan.urt.step_seconds,
            anchor=plan.urt.anchor,
            tzid=plan.urt.tzid,
        )
        next_tag = format_utc_us(next_at_us).replace(":", "").replace("-", "")
        next_outputs = tuple(
            DataRef(
                urn=f"{ref.urn.split('@run=', 1)[0]}@run={next_tag}",
                role=ref.role,
                sensitivity=ref.sensitivity,
                planned=True,
            )
            for ref in plan.outputs
        )
        next_id = _derived_event_id(
            "plan-next",
            {"parent": plan.event_id, "at": next_at_us, "uri": plan.uri.raw},
        )
        next_plan = UrtEventRecord(
            event_id=next_id,
            kind="intent",
            source=plan.source,
            urt=next_urt,
            uri=plan.uri,
            inputs=plan.inputs,
            outputs=next_outputs,
            status="planned",
            repository=plan.repository,
            actor=plan.actor,
            sensitivity=plan.sensitivity,
            owner_principal=plan.owner_principal,
            causation_id=succeeded_log.event_id,
            summary=plan.summary,
            metadata={**plan.metadata, "recurring_from": plan.event_id},
        )
        self.store.append(next_plan)
        return next_plan

    def run_due(
        self,
        ctx: AccessContext,
        *,
        now_us: int,
        repository: str | None = None,
        max_steps: int = 50,
    ) -> dict[str, Any]:
        """Run all due, authorized, dependency-satisfied `PLAN` records once (idempotent, fail-closed)."""
        dag = self.store.plan_dag(ctx, repository=repository, include_settled=False)
        if not dag["ok"]:
            return {
                "ok": False,
                "error": "plan_cycle_detected",
                "cycle_event_ids": dag["cycle_event_ids"],
                "executed": [],
                "failed": [],
                "expired": [],
                "deferred": [],
                "waiting_inputs": [],
                "materialized_next_plans": [],
            }

        settled = self.store.settled_plan_statuses()
        executed: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        expired: list[dict[str, Any]] = []
        deferred: list[str] = []
        waiting_inputs: list[dict[str, Any]] = []
        materialized_next: list[str] = []

        steps_run = 0
        for step in dag["steps"]:
            if steps_run >= max_steps:
                break
            plan_id = step["event_id"]
            if plan_id in settled:
                continue
            plan = self.store.get_record(plan_id)
            if plan is None:
                continue

            # 1. Temporal check: future vs expired window
            if plan.urt.at_us > now_us:
                deferred.append(plan_id)
                continue
            if plan.urt.end_us is not None and now_us > plan.urt.end_us:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="canceled",
                    start_us=now_us,
                    summary=f"execution window expired (end={format_utc_us(plan.urt.end_us)})",
                    metadata={"reason": "misfire_window_expired"},
                )
                settled[plan_id] = "canceled"
                expired.append({"plan_id": plan_id, "log_id": log_rec.event_id})
                continue

            # 2. Upstream DAG dependency status check
            upstream_failed = [dep for dep in step["depends_on"] if settled.get(dep) in {"failed", "canceled"}]
            if upstream_failed:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="canceled",
                    start_us=now_us,
                    summary=f"blocked by failed upstream plans: {','.join(upstream_failed)}",
                    metadata={"reason": "upstream_failed", "upstream": upstream_failed},
                )
                settled[plan_id] = "canceled"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "upstream_failed"})
                continue
            if any(settled.get(dep) != "succeeded" for dep in step["depends_on"]):
                waiting_inputs.append({"plan_id": plan_id, "reason": "waiting_dependencies"})
                continue

            # 3. Fail-closed URI & URN ACL authorization
            ok_uri, _ = self.store.policy.can_view_uri(
                plan.uri.raw, plan.sensitivity, ctx, owner_principal=plan.owner_principal
            )
            if not ok_uri:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="failed",
                    start_us=now_us,
                    summary="access_denied: caller not authorized for operation URI",
                    metadata={"reason": "access_denied_uri"},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "access_denied_uri"})
                continue

            # 4. Strict polyglot capability resolution & effect boundary check
            try:
                cap = self.catalog.resolve(plan.uri.raw, strict=True)
            except KeyError as exc:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="failed",
                    start_us=now_us,
                    summary=str(exc),
                    metadata={"reason": "unregistered_capability"},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "unregistered_capability"})
                continue

            disallowed = [eff for eff in cap.effects if eff.lower() not in self.allowed_effects]
            if disallowed:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="failed",
                    start_us=now_us,
                    summary=f"effect_not_allowed: {','.join(disallowed)}",
                    metadata={"reason": "effect_not_allowed", "disallowed_effects": disallowed},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "effect_not_allowed"})
                continue

            # 5. Dereference every URN_IN from content-addressed UrnVault under caller ACL
            raw_inputs: dict[str, bytes] = {}
            decoded_inputs: dict[str, Any] = {}
            resolved_in_refs: list[DataRef] = []
            missing_urns: list[str] = []
            denied_urn: str | None = None
            for ref in plan.inputs:
                try:
                    raw_bytes, meta = self.vault.get(ref.urn, ctx)
                except KeyError:
                    missing_urns.append(ref.urn)
                    continue
                except AccessDeniedError:
                    denied_urn = ref.urn
                    break
                raw_inputs[ref.urn] = raw_bytes
                try:
                    decoded_inputs[ref.urn] = json.loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    decoded_inputs[ref.urn] = raw_bytes.decode("utf-8", errors="replace")
                resolved_in_refs.append(
                    DataRef(
                        urn=ref.urn,
                        role=ref.role,
                        digest=meta.get("digest"),
                        sensitivity=meta.get("sensitivity", ref.sensitivity),
                        planned=False,
                    )
                )

            if denied_urn is not None:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    status="failed",
                    start_us=now_us,
                    summary=f"access_denied: caller cannot dereference input URN '{denied_urn}'",
                    metadata={"reason": "access_denied_urn_in", "urn": denied_urn},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "access_denied_urn_in"})
                continue

            if missing_urns:
                waiting_inputs.append({"plan_id": plan_id, "missing_urns": missing_urns})
                continue

            # 6. Execute capability and record causal LOG(started) -> LOG(succeeded|failed)
            t0 = time.monotonic()
            started_log = self._emit_log(
                plan,
                ctx,
                status="started",
                start_us=now_us,
                inputs=tuple(resolved_in_refs),
                summary=f"executing {cap.runtime} capability {plan.uri.raw}",
                metadata={"runtime": cap.runtime, "language": cap.language, "effects": list(cap.effects)},
            )
            try:
                result = self._invoke_capability(cap, plan, decoded_inputs, raw_inputs)
            except Exception as exc:
                elapsed_us = max(1, int((time.monotonic() - t0) * 1_000_000))
                fail_log = self._emit_log(
                    plan,
                    ctx,
                    status="failed",
                    start_us=now_us,
                    end_us=now_us + elapsed_us,
                    inputs=tuple(resolved_in_refs),
                    summary=f"execution_failed: {exc}",
                    metadata={"runtime": cap.runtime, "started_log_id": started_log.event_id},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": fail_log.event_id, "reason": str(exc)})
                steps_run += 1
                continue

            # Store output payload(s) in UrnVault under declared URN_OUT with verified ni:///sha-256 digests
            resolved_out_refs: list[DataRef] = []
            for idx, out_ref in enumerate(plan.outputs):
                if isinstance(result, dict) and out_ref.urn in result:
                    out_payload = result[out_ref.urn]
                elif isinstance(result, dict) and out_ref.role in result and len(plan.outputs) > 1:
                    out_payload = result[out_ref.role]
                else:
                    out_payload = result if idx == 0 or not isinstance(result, list) else result[idx]
                stored_ref = self.vault.put(
                    out_ref.urn,
                    out_payload if isinstance(out_payload, (bytes, str, dict)) else {"value": out_payload},
                    sensitivity=out_ref.sensitivity,
                    owner_principal=plan.owner_principal or ctx.principal,
                )
                resolved_out_refs.append(
                    DataRef(
                        urn=stored_ref.urn,
                        role=out_ref.role,
                        digest=stored_ref.digest,
                        sensitivity=stored_ref.sensitivity,
                        planned=False,
                    )
                )

            elapsed_us = max(1, int((time.monotonic() - t0) * 1_000_000))
            ok_log = self._emit_log(
                plan,
                ctx,
                status="succeeded",
                start_us=now_us,
                end_us=now_us + elapsed_us,
                inputs=tuple(resolved_in_refs),
                outputs=tuple(resolved_out_refs),
                summary=f"executed {cap.runtime} capability {plan.uri.raw}",
                metadata={"runtime": cap.runtime, "language": cap.language, "started_log_id": started_log.event_id},
            )
            settled[plan_id] = "succeeded"
            executed.append(
                {
                    "plan_id": plan_id,
                    "started_log_id": started_log.event_id,
                    "succeeded_log_id": ok_log.event_id,
                    "runtime": cap.runtime,
                    "outputs": [r.to_dict() for r in resolved_out_refs],
                }
            )
            steps_run += 1

            # 7. Recurring schedule (`step > 0`): materialize next PLAN occurrence automatically
            if plan.urt.step_seconds > 0:
                next_plan = self._materialize_next_occurrence(plan, ok_log)
                materialized_next.append(next_plan.event_id)

        return {
            "ok": True,
            "executed": executed,
            "failed": failed,
            "expired": expired,
            "deferred": deferred,
            "waiting_inputs": waiting_inputs,
            "materialized_next_plans": materialized_next,
        }
