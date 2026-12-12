"""Shared fixtures for URTLog tests that build access contexts and bus facades."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from urtlog import (
    AccessContext,
    CapabilityGrant,
    ServicePermissionEngine,
    UrtServiceFacade,
    UrnVault,
)
from urtlog.dsl import UrtEventRecord, UrtTime


def access_context(
    principal: str = "coder-1",
    *,
    roles: frozenset[str] = frozenset({"coder", "ops"}),
    groups: frozenset[str] = frozenset({"tellmesh"}),
    max_sensitivity: str = "secret",
) -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=roles,
        groups=groups,
        max_sensitivity=max_sensitivity,
    )


def uribus_access_context(role: str = "assistant") -> AccessContext:
    return access_context(
        "heyasa-orchestrator",
        roles=frozenset({role}),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )


def uribus_facade(tmp_path: Path, store: Any, reg: Any, *, grant_id: str) -> UrtServiceFacade:
    grants = (
        CapabilityGrant(
            grant_id=grant_id,
            subject_kind="service",
            uri_pattern="proc://**",
            allowed_effects=frozenset({"read", "write", "exec"}),
            allowed_roles=frozenset({"ops", "admin", "system", "assistant", "node"}),
        ),
    )
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)


def log_record(event_id: str, at_us: int, *, uri: Any) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="uribus",
        uri=uri,
        urt=UrtTime(at_us=at_us),
        status="succeeded",
    )


def write_advisory_descriptor(tmp_path: Path, entry_name: str, operations: list[dict[str, object]]) -> Path:
    entry = tmp_path / entry_name
    entry.write_text("def run():\n    return {'ok': True}\n", encoding="utf-8")
    desc = tmp_path / f"{entry_name}.json"
    desc.write_text(
        json.dumps(
            {
                "schema": "uritime.urtlog.advisory-bindings/v1",
                "operations": [{**op, "entry": entry.name} if "entry" not in op else op for op in operations],
            }
        ),
        encoding="utf-8",
    )
    return desc


def slow_post_handler(
    entered: Any,
    release: Any,
    *,
    timeout: float = 2.0,
    require_release: bool = False,
) -> Callable[..., dict[str, Any]]:
    def slow_post(_origin: str, _path: str, payload: dict, _timeout: float) -> dict:
        entered.set()
        waited = release.wait(timeout=timeout)
        if require_release:
            assert waited
        options = list(payload["questions"][0]["options"])
        probs = {key: (1.0 if key == "NO_MATCH" else 0.0) for key in options}
        return {"probabilities": {"selected_operation": probs}}

    return slow_post
