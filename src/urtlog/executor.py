"""Fail-closed dual-mode executor with 6-stage lifecycle, in-flight typed logs, custody propagation, and audit."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import subprocess
import sys
import time
from typing import Any

from .adapters import PolyglotUriCatalog, ResolvedCapability
from .dsl import Custody, DataRef, UrtEventRecord, UrtTime, format_utc_us
from .security import AccessContext, AccessDeniedError, UrnVault
from .store import UrtLogStore


def _derived_event_id(prefix: str, parts: dict[str, Any]) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(raw).hexdigest()[:16]}"


class UrtExecutor:
    """Execute due `PLAN` records using the exact same `UrtEventRecord` schema, emitting full lifecycle & in-flight logs."""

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
        run_id: str,
        stage: str,
        status: str,
        start_us: int,
        end_us: int | None = None,
        log_type: str = "lifecycle",
        log_urn: str | None = None,
        sensitivity: str | None = None,
        inputs: tuple[DataRef, ...] | None = None,
        outputs: tuple[DataRef, ...] | None = None,
        summary: str = "",
        metadata: dict[str, Any] | None = None,
        seq_hint: int = 0,
        claim_once: bool = False,
    ) -> UrtEventRecord:
        urt = (
            UrtTime(at_us=start_us, start_us=start_us, end_us=end_us, tzid=plan.urt.tzid)
            if end_us is not None and end_us > start_us
            else UrtTime(at_us=start_us, tzid=plan.urt.tzid)
        )
        plan_custody = plan.effective_custody
        delegation = (
            plan_custody.delegation_chain
            if ctx.principal in plan_custody.delegation_chain
            else (*plan_custody.delegation_chain, plan_custody.commissioned_by, ctx.principal)
        )
        # Deduplicate preserving order
        delegation = tuple(dict.fromkeys(delegation))
        custody = Custody(
            commissioned_by=plan_custody.commissioned_by,
            delegation_chain=delegation,
            executed_by=ctx.principal,
            recipients=plan_custody.recipients,
        )
        call_path = f"/{plan.event_id}/{run_id}/{stage}" + (f"/{seq_hint:03d}_{log_type}" if stage == "in_flight" else "")
        event_identity = {"plan": plan.event_id, "scope": "approved-task-execution"} if claim_once else {
            "plan": plan.event_id, "run": run_id, "stage": stage, "seq": seq_hint, "status": status,
            "at": start_us, "summary": summary,
        }
        rec = UrtEventRecord(
            event_id=_derived_event_id("exec", event_identity),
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
            sensitivity=sensitivity or plan.sensitivity,
            owner_principal=plan.owner_principal or ctx.principal,
            causation_id=plan.event_id,
            summary=summary or plan.summary,
            metadata={**plan.metadata, **(metadata or {})},
            run_id=run_id,
            parent_run_id=plan.run_id or plan.event_id,
            call_path=call_path,
            stage=stage,
            log_type=log_type,
            log_urn=log_urn,
            custody=custody,
        )
        inserted = self.store.append(rec)
        if claim_once and not inserted:
            raise PermissionError("approval_plan_execution_already_claimed")
        return rec

    def _invoke_capability(
        self,
        cap: ResolvedCapability,
        plan: UrtEventRecord,
        run_id: str,
        ctx: AccessContext,
        now_us: int,
        decoded_inputs: dict[str, Any],
        raw_inputs: dict[str, bytes],
        resolved_in_refs: tuple[DataRef, ...],
    ) -> tuple[Any, list[str]]:
        in_flight_ids: list[str] = []
        seq_counter = 0

        def emit_log(
            log_type: str,
            payload: dict[str, Any] | str,
            *,
            sensitivity: str = "internal",
            summary: str = "",
        ) -> str:
            nonlocal seq_counter
            seq_counter += 1
            log_urn = f"urn:uritime:log:{run_id}:{seq_counter:03d}:{log_type}"
            log_ref = self.vault.put(
                log_urn,
                payload,
                sensitivity=sensitivity,
                owner_principal=plan.owner_principal or ctx.principal,
                commissioned_by=plan.effective_custody.commissioned_by,
                recipients=plan.effective_custody.recipients if sensitivity != "secret" else (),
            )
            rec = self._emit_log(
                plan,
                ctx,
                run_id=run_id,
                stage="in_flight",
                status="started",
                start_us=now_us + seq_counter,
                log_type=log_type,
                log_urn=log_urn,
                sensitivity=sensitivity,
                inputs=resolved_in_refs,
                outputs=(DataRef(urn=log_urn, role=log_type, digest=log_ref.digest, sensitivity=sensitivity, planned=False),),
                summary=summary or f"in-flight {log_type} from {plan.uri.raw}",
                seq_hint=seq_counter,
            )
            in_flight_ids.append(rec.event_id)
            return log_urn

        payload_ctx: dict[str, Any] = {
            "uri": plan.uri.raw,
            "op_path": plan.op_path,
            "run_id": run_id,
            "params": dict(plan.uri.params),
            "inputs": decoded_inputs,
            "outputs": [r.urn for r in plan.outputs],
            "repository": plan.repository,
            "emit_log": emit_log,
        }
        if cap.handler is not None:
            return cap.handler(payload_ctx, raw_inputs), in_flight_ids

        if cap.entrypoint is None or not cap.entrypoint.is_file():
            raise RuntimeError(f"capability '{cap.uri}' has neither in-process handler nor existing entrypoint")

        if len(decoded_inputs) == 1:
            only_val = next(iter(decoded_inputs.values()))
            stdin_obj = {**plan.uri.params, **only_val} if isinstance(only_val, dict) else {"value": only_val, **plan.uri.params}
        elif decoded_inputs:
            stdin_obj = {k: v for k, v in payload_ctx.items() if k != "emit_log"}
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
        # Parse optional structured in-flight logs emitted on stderr (`URTLOG_EVENT:{...}`)
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        if stderr_text:
            for line in stderr_text.splitlines():
                if line.startswith("URTLOG_EVENT:"):
                    try:
                        ev = json.loads(line[len("URTLOG_EVENT:") :])
                        emit_log(
                            str(ev.get("log_type") or "trace"),
                            ev.get("payload") if "payload" in ev else ev,
                            sensitivity=str(ev.get("sensitivity") or "internal"),
                            summary=str(ev.get("summary") or ""),
                        )
                    except json.JSONDecodeError:
                        pass
        if proc.returncode != 0:
            err = stderr_text or f"exit code {proc.returncode}"
            raise RuntimeError(f"capability '{cap.uri}' failed: {err}")
        out_text = proc.stdout.decode("utf-8", errors="replace").strip()
        if not out_text:
            return {}, in_flight_ids
        try:
            return json.loads(out_text), in_flight_ids
        except json.JSONDecodeError:
            return {"stdout": out_text}, in_flight_ids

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
            stage="commissioned",
            custody=plan.effective_custody,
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
        plan_event_id: str | None = None,
        before_execute: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Run due plans, optionally selecting one event and checking authorization before effects."""
        if before_execute is not None and not plan_event_id:
            raise ValueError("execution authorization requires an exact plan selector")
        dag = self.store.plan_dag(ctx, repository=repository, include_settled=False)
        if not dag["ok"] and (plan_event_id is None or plan_event_id in dag["cycle_event_ids"]):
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
            if (plan_event_id is not None and plan_id != plan_event_id) or plan_id in settled:
                continue
            plan = self.store.get_record(plan_id)
            if plan is None or plan.metadata.get("requires_explicit_execution") is True:
                continue
            run_id = _derived_event_id("run", {"plan": plan_id, "at": now_us, "actor": ctx.principal})

            # 1. Temporal readiness & misfire protection
            if plan.urt.at_us > now_us:
                deferred.append(plan_id)
                continue
            if plan.urt.end_us is not None and now_us > plan.urt.end_us:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
                    status="canceled",
                    start_us=now_us,
                    summary=f"execution window expired (end={format_utc_us(plan.urt.end_us)})",
                    metadata={"reason": "misfire_window_expired"},
                )
                settled[plan_id] = "canceled"
                expired.append({"plan_id": plan_id, "log_id": log_rec.event_id})
                continue

            # 2. Upstream DAG dependency status
            upstream_failed = [dep for dep in step["depends_on"] if settled.get(dep) in {"failed", "canceled"}]
            if upstream_failed:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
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

            # 3. Audited fail-closed SOA/POA operation authorization
            ok_uri, _ = self.store.policy.audit_operation_access(
                plan.uri.raw,
                plan.sensitivity,
                ctx,
                owner_principal=plan.owner_principal,
                action="execute",
                target_kind="poa" if plan.uri.scheme in {"proc", "taskand"} else "soa",
                commissioned_by=plan.effective_custody.commissioned_by,
                run_id=run_id,
                at_us=now_us,
            )
            if not ok_uri:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
                    status="failed",
                    start_us=now_us,
                    log_type="security",
                    summary="access_denied: caller not authorized for operation URI",
                    metadata={"reason": "access_denied_uri"},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "access_denied_uri"})
                continue

            # 4. Strict capability resolution & effect boundary
            try:
                cap = self.catalog.resolve(plan.uri.raw, strict=True)
            except KeyError as exc:
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
                    status="failed",
                    start_us=now_us,
                    log_type="error",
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
                    run_id=run_id,
                    stage="completed",
                    status="failed",
                    start_us=now_us,
                    log_type="security",
                    summary=f"effect_not_allowed: {','.join(disallowed)}",
                    metadata={"reason": "effect_not_allowed", "disallowed_effects": disallowed},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": "effect_not_allowed"})
                continue

            # 5. Stage `input_bound`: audited URN_IN dereference with content integrity verification
            raw_inputs: dict[str, bytes] = {}
            decoded_inputs: dict[str, Any] = {}
            resolved_in_refs: list[DataRef] = []
            missing_urns: list[str] = []
            input_failure: tuple[str, str, str] | None = None
            for ref in plan.inputs:
                try:
                    raw_bytes, meta = self.vault.get(ref.urn, ctx, run_id=run_id, at_us=now_us)
                except KeyError:
                    missing_urns.append(ref.urn)
                    continue
                except AccessDeniedError:
                    input_failure = (
                        "access_denied_urn_in", ref.urn,
                        f"access_denied: caller cannot dereference input URN '{ref.urn}'",
                    )
                    break
                if ref.digest is not None and ref.digest != meta["digest"]:
                    input_failure = (
                        "input_digest_mismatch", ref.urn,
                        f"verified input URN '{ref.urn}' differs from the digest declared in the plan",
                    )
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

            if input_failure is not None:
                reason, urn, summary = input_failure
                log_rec = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
                    status="failed",
                    start_us=now_us,
                    log_type="security",
                    summary=summary,
                    metadata={"reason": reason, "urn": urn},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": log_rec.event_id, "reason": reason})
                continue

            if missing_urns:
                waiting_inputs.append({"plan_id": plan_id, "missing_urns": missing_urns})
                continue

            if before_execute is not None:
                self._emit_log(
                    plan, ctx, run_id=run_id, stage="started", status="started", start_us=now_us,
                    log_type="security", inputs=(), outputs=(), claim_once=True,
                    summary="reserved exact approval execution",
                )
                before_execute()

            in_refs_tuple = tuple(resolved_in_refs)
            if in_refs_tuple:
                self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="input_bound",
                    status="started",
                    start_us=now_us,
                    inputs=in_refs_tuple,
                    outputs=(),
                    summary=f"bound {len(in_refs_tuple)} verified input URN(s)",
                )

            # 6. Stage `started` -> `in_flight` -> `output_committed` -> `completed`
            t0 = time.monotonic()
            started_log = self._emit_log(
                plan,
                ctx,
                run_id=run_id,
                stage="started",
                status="started",
                start_us=now_us,
                inputs=in_refs_tuple,
                summary=f"executing {cap.runtime} capability {plan.uri.raw}",
                metadata={"runtime": cap.runtime, "language": cap.language, "effects": list(cap.effects)},
            )
            try:
                result, in_flight_ids = self._invoke_capability(
                    cap, plan, run_id, ctx, now_us, decoded_inputs, raw_inputs, in_refs_tuple
                )
            except Exception as exc:
                elapsed_us = max(1, int((time.monotonic() - t0) * 1_000_000))
                fail_log = self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="completed",
                    status="failed",
                    start_us=now_us,
                    end_us=now_us + elapsed_us,
                    log_type="error",
                    inputs=in_refs_tuple,
                    summary=f"execution_failed: {exc}",
                    metadata={"runtime": cap.runtime, "started_log_id": started_log.event_id},
                )
                settled[plan_id] = "failed"
                failed.append({"plan_id": plan_id, "log_id": fail_log.event_id, "reason": str(exc)})
                steps_run += 1
                continue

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
                    commissioned_by=plan.effective_custody.commissioned_by,
                    recipients=plan.effective_custody.recipients,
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
            out_refs_tuple = tuple(resolved_out_refs)
            if out_refs_tuple:
                self._emit_log(
                    plan,
                    ctx,
                    run_id=run_id,
                    stage="output_committed",
                    status="started",
                    start_us=now_us + elapsed_us,
                    inputs=in_refs_tuple,
                    outputs=out_refs_tuple,
                    summary=f"committed {len(out_refs_tuple)} output URN(s) to vault",
                )

            ok_log = self._emit_log(
                plan,
                ctx,
                run_id=run_id,
                stage="completed",
                status="succeeded",
                start_us=now_us,
                end_us=now_us + elapsed_us + 1,
                log_type="summary",
                inputs=in_refs_tuple,
                outputs=out_refs_tuple,
                summary=f"executed {cap.runtime} capability {plan.uri.raw}",
                metadata={
                    "runtime": cap.runtime,
                    "language": cap.language,
                    "started_log_id": started_log.event_id,
                    "in_flight_log_count": len(in_flight_ids),
                },
            )
            settled[plan_id] = "succeeded"
            executed.append(
                {
                    "plan_id": plan_id,
                    "run_id": run_id,
                    "started_log_id": started_log.event_id,
                    "in_flight_log_ids": in_flight_ids,
                    "succeeded_log_id": ok_log.event_id,
                    "runtime": cap.runtime,
                    "outputs": [r.to_dict() for r in resolved_out_refs],
                }
            )
            steps_run += 1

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
