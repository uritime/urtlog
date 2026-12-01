"""Drop-in Python SDK for embedding URTLog in paxlet, dockuri, taskand, polycell, forge, and heyasa."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
from typing import Any, Iterator

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from .registry import RegistryEntry, UnifiedRegistry
from .security import AccessContext, SecurityPolicy, UrnVault
from .store import UrtLogStore


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


class UrtSpan:
    """Active operation execution span keeping a constant operation URI while emitting staged & in-flight logs."""

    def __init__(
        self,
        client: "UrtClient",
        *,
        uri: str,
        source: str,
        repository: str | None,
        inputs: tuple[DataRef, ...],
        custody: Custody,
        sensitivity: str,
        run_id: str,
        parent_run_id: str | None,
    ) -> None:
        self._client = client
        self.op_uri = OperationUri.parse(uri)
        self.source = source
        self.repository = repository
        self.inputs = inputs
        self.outputs: list[DataRef] = []
        self.custody = custody
        self.sensitivity = sensitivity
        self.run_id = run_id
        self.parent_run_id = parent_run_id
        self.start_us = _now_us()
        self._seq = 0

    def emit_log(
        self,
        log_type: str,
        payload: dict[str, Any] | str,
        *,
        sensitivity: str | None = None,
        summary: str = "",
    ) -> str:
        self._seq += 1
        sens = sensitivity or self.sensitivity
        log_urn = f"urn:uritime:log:{self.run_id}:{self._seq:03d}:{log_type}"
        ref = self._client.vault.put(
            log_urn,
            payload,
            sensitivity=sens,
            owner_principal=self.custody.commissioned_by,
            commissioned_by=self.custody.commissioned_by,
            recipients=self.custody.recipients if sens != "secret" else (),
        )
        ts = _now_us()
        self._client.store.append(
            UrtEventRecord(
                event_id=f"sdk-{self.run_id}-log-{self._seq:03d}",
                kind="log",
                source=self.source,
                urt=UrtTime(at_us=ts),
                uri=self.op_uri,
                inputs=self.inputs,
                outputs=(DataRef(urn=log_urn, role=log_type, digest=ref.digest, sensitivity=sens),),
                status="started",
                repository=self.repository,
                actor=self.custody.executed_by,
                sensitivity=sens,
                owner_principal=self.custody.commissioned_by,
                run_id=self.run_id,
                parent_run_id=self.parent_run_id,
                call_path=f"/{self.parent_run_id or self.run_id}/{self.run_id}/in_flight/{self._seq:03d}_{log_type}",
                stage="in_flight",
                log_type=log_type,
                log_urn=log_urn,
                summary=summary or f"{log_type} during {self.op_uri.raw}",
                custody=self.custody,
            )
        )
        return log_urn

    def commit_output(
        self,
        urn: str,
        payload: dict[str, Any] | bytes | str,
        *,
        role: str = "primary",
        sensitivity: str | None = None,
    ) -> DataRef:
        sens = sensitivity or self.sensitivity
        ref = self._client.vault.put(
            urn,
            payload,
            sensitivity=sens,
            owner_principal=self.custody.commissioned_by,
            commissioned_by=self.custody.commissioned_by,
            recipients=self.custody.recipients,
        )
        out_ref = DataRef(urn=ref.urn, role=role, digest=ref.digest, sensitivity=sens)
        self.outputs.append(out_ref)
        self._client.registry.register_urn(
            urn,
            owner=self.custody.commissioned_by,
            system=self.source,
            sensitivity=sens,
            revision=ref.digest or "observed",
        )
        self._client.store.append(
            UrtEventRecord(
                event_id=f"sdk-{self.run_id}-out-{len(self.outputs):02d}",
                kind="log",
                source=self.source,
                urt=UrtTime(at_us=_now_us()),
                uri=self.op_uri,
                inputs=self.inputs,
                outputs=(out_ref,),
                status="started",
                repository=self.repository,
                actor=self.custody.executed_by,
                sensitivity=sens,
                owner_principal=self.custody.commissioned_by,
                run_id=self.run_id,
                parent_run_id=self.parent_run_id,
                call_path=f"/{self.parent_run_id or self.run_id}/{self.run_id}/output_committed",
                stage="output_committed",
                summary=f"committed {urn}",
                custody=self.custody,
            )
        )
        return out_ref


class UrtClient:
    """Zero-dependency SDK entry point for Python projects integrating `uritime-urtlog` via `pyproject.toml`."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        source: str = "sdk",
        repository: str | None = None,
        policy: SecurityPolicy | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.source = source
        self.repository = repository
        self.policy = policy or SecurityPolicy()
        self.store = UrtLogStore(self.state_dir, policy=self.policy)
        self.vault = UrnVault(self.state_dir / "vault", policy=self.policy)
        self.registry = UnifiedRegistry(self.state_dir, policy=self.policy)
        self._facade: Any = None

    @property
    def uribus(self) -> Any:
        """Return a lazy `UrtServiceFacade.uribus` with all 12 UriBus route families registered."""
        if self._facade is None:
            from .server import UrtServiceFacade

            self._facade = UrtServiceFacade(self.store, self.vault, self.registry)
        return self._facade.uribus

    def call_uribus(
        self,
        uri: str,
        arguments: dict[str, Any] | None = None,
        *,
        actor: str | None = None,
        roles: tuple[str, ...] = ("assistant",),
        tenant: str = "default",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a `proc://` operation on `UrtServiceFacade.uribus` with PLAN->LOG auditing."""
        return self.uribus.call(
            uri,
            dict(arguments or {}),
            actor=actor or self.source,
            roles=roles,
            tenant=tenant,
            idempotency_key=idempotency_key,
        )

    @classmethod
    def from_env(
        cls,
        *,
        env_var: str = "URTLOG_STATE_DIR",
        source: str = "sdk",
        repository: str | None = None,
    ) -> "UrtClient | None":
        """Fail-closed opt-in initializer: returns `None` when `URTLOG_STATE_DIR` is not explicitly configured."""
        raw = os.environ.get(env_var, "").strip()
        if not raw:
            return None
        return cls(Path(raw), source=source, repository=repository)

    def close(self) -> None:
        self.store.close()
        self.registry.close()

    def __enter__(self) -> "UrtClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @contextmanager
    def span(
        self,
        uri: str,
        *,
        inputs: dict[str, Any] | None = None,
        commissioned_by: str = "system",
        executed_by: str = "system",
        recipients: tuple[str, ...] = (),
        sensitivity: str = "internal",
        parent_run_id: str | None = None,
        repository: str | None = None,
    ) -> Iterator[UrtSpan]:
        start_us = _now_us()
        run_id = "run-" + hashlib.sha256(f"{start_us}|{uri}|{commissioned_by}".encode("utf-8")).hexdigest()[:14]
        custody = Custody(
            commissioned_by=commissioned_by,
            delegation_chain=tuple(dict.fromkeys((commissioned_by, executed_by))),
            executed_by=executed_by,
            recipients=recipients,
        )
        in_refs: list[DataRef] = []
        for urn, payload in (inputs or {}).items():
            ref = self.vault.put(
                urn,
                payload,
                sensitivity=sensitivity,
                owner_principal=commissioned_by,
                commissioned_by=commissioned_by,
                recipients=recipients,
            )
            in_refs.append(ref)
            self.registry.register_urn(urn, owner=commissioned_by, system=self.source, sensitivity=sensitivity, revision=ref.digest or "observed")

        sp = UrtSpan(
            self,
            uri=uri,
            source=self.source,
            repository=repository or self.repository,
            inputs=tuple(in_refs),
            custody=custody,
            sensitivity=sensitivity,
            run_id=run_id,
            parent_run_id=parent_run_id,
        )
        self.registry.upsert(
            RegistryEntry(
                entry_id=f"{self.source}:{uri}",
                kind="uri",
                address=uri,
                owner=repository or self.repository or self.source,
                system=self.source,
                description=f"SDK-traced {self.source} operation",
                effects=("read",),
                available=True,
                canonical=uri.startswith(("proc://", "task://", "subllm://", "urn:")),
                revision="runtime",
            )
        )
        if sp.inputs:
            self.store.append(
                UrtEventRecord(
                    event_id=f"sdk-{run_id}-in",
                    kind="log",
                    source=self.source,
                    urt=UrtTime(at_us=start_us),
                    uri=sp.op_uri,
                    inputs=sp.inputs,
                    outputs=(),
                    status="started",
                    repository=sp.repository,
                    actor=executed_by,
                    sensitivity=sensitivity,
                    owner_principal=commissioned_by,
                    run_id=run_id,
                    parent_run_id=parent_run_id,
                    call_path=f"/{parent_run_id or run_id}/{run_id}/input_bound",
                    stage="input_bound",
                    custody=custody,
                )
            )
        self.store.append(
            UrtEventRecord(
                event_id=f"sdk-{run_id}-start",
                kind="log",
                source=self.source,
                urt=UrtTime(at_us=start_us),
                uri=sp.op_uri,
                inputs=sp.inputs,
                outputs=(),
                status="started",
                repository=sp.repository,
                actor=executed_by,
                sensitivity=sensitivity,
                owner_principal=commissioned_by,
                run_id=run_id,
                parent_run_id=parent_run_id,
                call_path=f"/{parent_run_id or run_id}/{run_id}/started",
                stage="started",
                custody=custody,
            )
        )
        try:
            yield sp
        except Exception as exc:
            end_us = max(start_us + 1, _now_us())
            self.store.append(
                UrtEventRecord(
                    event_id=f"sdk-{run_id}-fail",
                    kind="log",
                    source=self.source,
                    urt=UrtTime(at_us=start_us, start_us=start_us, end_us=end_us),
                    uri=sp.op_uri,
                    inputs=sp.inputs,
                    outputs=tuple(sp.outputs),
                    status="failed",
                    repository=sp.repository,
                    actor=executed_by,
                    sensitivity=sensitivity,
                    owner_principal=commissioned_by,
                    run_id=run_id,
                    parent_run_id=parent_run_id,
                    call_path=f"/{parent_run_id or run_id}/{run_id}/completed",
                    stage="completed",
                    log_type="error",
                    summary=f"{type(exc).__name__}: {exc}",
                    custody=custody,
                )
            )
            raise
        else:
            end_us = max(start_us + 1, _now_us())
            self.store.append(
                UrtEventRecord(
                    event_id=f"sdk-{run_id}-done",
                    kind="log",
                    source=self.source,
                    urt=UrtTime(at_us=start_us, start_us=start_us, end_us=end_us),
                    uri=sp.op_uri,
                    inputs=sp.inputs,
                    outputs=tuple(sp.outputs),
                    status="succeeded",
                    repository=sp.repository,
                    actor=executed_by,
                    sensitivity=sensitivity,
                    owner_principal=commissioned_by,
                    run_id=run_id,
                    parent_run_id=parent_run_id,
                    call_path=f"/{parent_run_id or run_id}/{run_id}/completed",
                    stage="completed",
                    log_type="summary",
                    summary=f"completed {uri}",
                    custody=custody,
                )
            )

    def emit_paxlet_receipt(
        self,
        receipt: dict[str, Any],
        *,
        commissioned_by: str = "paxlet",
        recipients: tuple[str, ...] = ("group:ops", "heyasa"),
        repository: str = "dockuri/paxlet",
    ) -> UrtEventRecord:
        """Bridge a native `paxlet/0.1` execution receipt directly into `UrtLogStore` + `UnifiedRegistry`."""
        identity = receipt.get("identity") or {}
        urn = str(identity.get("urn") or "urn:paxlet:unknown:unknown")
        action = str(receipt.get("action") or "run")
        version = str(identity.get("version") or "0.0.0")
        op_uri_raw = f"{urn}:{action}"
        start_us = parse_utc_us(str(receipt["started_at"])) if receipt.get("started_at") else _now_us()
        end_us = parse_utc_us(str(receipt["finished_at"])) if receipt.get("finished_at") else start_us + 1
        if end_us <= start_us:
            end_us = start_us + 1
        exit_code = int(receipt.get("exit_code", 0))
        status = "succeeded" if exit_code == 0 else "failed"
        in_digest = str(receipt.get("input_digest") or "unknown")
        out_digest = str(receipt.get("output_digest") or "none")
        node = str(receipt.get("node") or "paxlet-local")
        eid = "pxl-" + hashlib.sha256(f"{urn}|{action}|{start_us}|{in_digest}".encode("utf-8")).hexdigest()[:16]

        self.registry.upsert(
            RegistryEntry(
                entry_id=f"paxlet:{urn}:{action}",
                kind="uri",
                address=op_uri_raw,
                owner=repository,
                system="paxlet",
                description=f"Paxlet action {urn}:{action} v{version}",
                effects=("pure",) if not receipt.get("granted_secret_names") else ("secret",),
                available=True,
                canonical=True,
                revision=version,
                linked_urn=urn,
            )
        )
        rec = UrtEventRecord(
            event_id=eid,
            kind="log",
            source="paxlet",
            urt=UrtTime(at_us=start_us, start_us=start_us, end_us=end_us),
            uri=OperationUri.parse(op_uri_raw),
            inputs=(DataRef(urn=f"urn:paxlet:input:{in_digest.replace(':', '-')}", role="input"),),
            outputs=(DataRef(urn=f"urn:paxlet:receipt:{eid}", role="receipt"),),
            status=status,
            repository=repository,
            actor=node,
            owner_principal=commissioned_by,
            run_id=eid,
            stage="completed",
            log_type="summary" if exit_code == 0 else "error",
            summary=f"paxlet {urn}:{action} exit={exit_code}",
            metadata={"version": version, "exit_code": exit_code, "output_digest": out_digest, "package_digest": receipt.get("package_digest")},
            custody=Custody(commissioned_by=commissioned_by, executed_by=node, recipients=recipients),
        )
        self.store.append(rec)
        return rec
