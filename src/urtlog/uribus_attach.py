"""Standardized `uritime.uribus.attach/v1` adapter for attaching UriRun frameworks to UriBus.

Any framework (`dockuri`, `taskand`, `paxlet`, `urirun`, `tellmesh`, `app-heyasa`, or custom)
can attach in one call:
  1. Import its `urirun` / `urirun-contract` operations into `UnifiedRegistry`.
  2. Register contracted handlers on `UriBus` with placement & `ServicePermissionEngine` gating.
  3. Emit an auditable `uritime.urtlog/event/v2` attachment record so HeyAsa & OQLLM immediately
     discover the framework's live control surface.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .dsl import Custody, OperationUri, UrtEventRecord, UrtTime
from .registry import UnifiedRegistry
from .security_acl import AccessContext
from .store import UrtLogStore
from .urirun_bridge import (
    import_urirun_contracts_into_registry,
    register_urirun_connector_on_bus,
)

URIBUS_ATTACH_SCHEMA = "uritime.uribus.attach/v1"
URIRUN_DISCOVERY_SCHEMA = "uritime.uribus.frameworks/v1"
MAX_MANIFEST_BYTES = 1_048_576
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")

MANIFEST_FILENAMES: dict[str, tuple[str, ...]] = {
    "dockuri": ("dockuri.json", "connector.manifest.json"),
    "taskand": ("taskand.json", "connector.manifest.json"),
    "paxlet": ("paxlet.json", "connector.manifest.json"),
    "urirun": ("connector.manifest.json", "contracts.json"),
}

FRAMEWORK_PROFILES: dict[str, dict[str, str]] = {
    "dockuri": {"scheme": "proc", "subject_kind": "code_service", "system": "dockuri"},
    "taskand": {"scheme": "proc", "subject_kind": "code_service", "system": "taskand"},
    "paxlet": {"scheme": "proc", "subject_kind": "code_service", "system": "paxlet"},
    "urirun": {"scheme": "proc", "subject_kind": "service", "system": "urirun"},
    "tellmesh": {"scheme": "device", "subject_kind": "device", "system": "tellmesh"},
    "app-heyasa": {"scheme": "proc", "subject_kind": "service", "system": "app-heyasa"},
    "custom": {"scheme": "proc", "subject_kind": "service", "system": "custom"},
}


def _clean_slug(value: str, fallback: str) -> str:
    slug = _SLUG_RE.sub("-", value.strip().lower()).strip("-")
    return slug or fallback


@dataclass(frozen=True)
class AttachReceipt:
    """Result of attaching one framework/app to UriBus + UnifiedRegistry."""

    framework: str
    app: str
    target: str
    scheme: str
    subject_kind: str
    registered_uris: tuple[str, ...] = ()
    registry_count: int = 0
    event_id: str | None = None
    schema: str = URIBUS_ATTACH_SCHEMA
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "framework": self.framework,
            "app": self.app,
            "target": self.target,
            "scheme": self.scheme,
            "subject_kind": self.subject_kind,
            "registered_uris": list(self.registered_uris),
            "registry_count": self.registry_count,
            "event_id": self.event_id,
            "metadata": dict(self.metadata),
        }


def resolve_framework_profile(framework: str) -> dict[str, str]:
    """Return canonical defaults (`scheme`, `subject_kind`, `system`) for a framework."""
    key = _clean_slug(framework, "custom")
    return dict(FRAMEWORK_PROFILES.get(key) or {"scheme": "proc", "subject_kind": "service", "system": key})


def attach_urirun_framework(
    bus: Any,
    registry: UnifiedRegistry | None,
    *,
    framework: str,
    app: str,
    source: Any,
    handlers: Mapping[str, Callable[..., Any]],
    store: UrtLogStore | None = None,
    permission_engine: Any | None = None,
    ctx_resolver: Callable[[Any], AccessContext] | None = None,
    scheme: str | None = None,
    subject_kind: str | None = None,
    owner: str | None = None,
    allowed_roles: Iterable[str] = ("assistant", "ops"),
    sensitivity: str = "internal",
    store_result_in_vault: bool = False,
    actor: str = "urn:uritime:uribus:service:attach",
    tenant: str = "default",
) -> AttachReceipt:
    """Attach a `dockuri`/`taskand`/`paxlet`/`urirun` framework onto UriBus in one standardized call."""
    fw = _clean_slug(framework, "custom")
    app_slug = _clean_slug(app, "default")
    profile = resolve_framework_profile(fw)
    eff_scheme = (scheme or profile["scheme"]).strip().lower()
    eff_kind = subject_kind or profile["subject_kind"]
    eff_owner = owner or f"{fw}:{app_slug}"
    target = f"{fw}/{app_slug}"

    registry_count = 0
    if registry is not None:
        registry_count = import_urirun_contracts_into_registry(
            registry,
            source,
            scheme=eff_scheme,
            target=target,
            owner=eff_owner,
            system=profile["system"],
            sensitivity=sensitivity,
        )

    registered = tuple(
        register_urirun_connector_on_bus(
            bus,
            source,
            handlers,
            scheme=eff_scheme,
            target=target,
            subject_kind=eff_kind,
            allowed_roles=allowed_roles,
            sensitivity=sensitivity,
            store_result_in_vault=store_result_in_vault,
            permission_engine=permission_engine,
            ctx_resolver=ctx_resolver,
        )
    )

    eff_store = store if store is not None else getattr(bus, "store", None)
    event_id: str | None = None
    if eff_store is not None and hasattr(eff_store, "append"):
        now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        digest = hashlib.sha256(
            f"{fw}|{app_slug}|{','.join(registered)}|{now_us}".encode("utf-8")
        ).hexdigest()[:16]
        event_id = f"uribus-attach-{digest}"
        rec = UrtEventRecord(
            event_id=event_id,
            kind="log",
            source=fw,
            urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse(f"proc://uribus/framework/{fw}/attach"),
            status="succeeded",
            stage="completed",
            actor=actor,
            owner_principal=actor,
            summary=f"Attached {fw}/{app_slug} ({len(registered)} urirun handlers, {registry_count} registry entries)",
            metadata={
                "schema": URIBUS_ATTACH_SCHEMA,
                "tenant": tenant,
                "framework": fw,
                "app": app_slug,
                "target": target,
                "subject_kind": eff_kind,
                "registered_uris": list(registered),
                "registry_count": registry_count,
            },
            custody=Custody(commissioned_by=actor, executed_by=f"urn:uritime:uribus:framework:{fw}"),
        )
        eff_store.append(rec)

    return AttachReceipt(
        framework=fw,
        app=app_slug,
        target=target,
        scheme=eff_scheme,
        subject_kind=eff_kind,
        registered_uris=registered,
        registry_count=registry_count,
        event_id=event_id,
    )


def discover_urirun_manifests(
    roots: Iterable[str | Path] | None = None,
    *,
    max_depth: int = 3,
    limit: int = 64,
) -> list[dict[str, Any]]:
    """Discover `dockuri`/`taskand`/`paxlet`/`urirun` manifest files under explicit or env roots."""
    if roots is None:
        raw_env = os.environ.get("URIBUS_CONNECTOR_ROOTS", "").strip()
        root_paths = [Path(p.strip()) for p in raw_env.split(os.pathsep) if p.strip()]
    else:
        root_paths = [Path(p) for p in roots]

    wanted = {fname: fw for fw, fnames in MANIFEST_FILENAMES.items() for fname in fnames}
    found: list[dict[str, Any]] = []
    seen: set[Path] = set()

    for root in root_paths:
        if not root.is_dir():
            continue
        base_depth = len(root.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(root):
            cur = Path(dirpath)
            depth = len(cur.resolve().parts) - base_depth
            if depth >= max_depth:
                dirnames[:] = []
            else:
                dirnames[:] = [d for d in sorted(dirnames) if not d.startswith(".") and d not in {"node_modules", "__pycache__", "venv", ".venv"}]
            for fname in sorted(filenames):
                if fname not in wanted:
                    continue
                fpath = (cur / fname).resolve()
                if fpath in seen:
                    continue
                seen.add(fpath)
                try:
                    if fpath.stat().st_size > MAX_MANIFEST_BYTES:
                        continue
                    data = json.loads(fpath.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(data, Mapping):
                    continue
                fw = str(data.get("framework") or wanted[fname]).strip().lower()
                app_name = str(data.get("app") or data.get("name") or cur.name).strip()
                contracts = data.get("contracts") if isinstance(data.get("contracts"), Mapping) else {}
                found.append(
                    {
                        "framework": _clean_slug(fw, "urirun"),
                        "app": _clean_slug(app_name, "default"),
                        "manifest_path": str(fpath),
                        "contract_count": len(contracts),
                        "routes": sorted(str(k) for k in contracts.keys()),
                    }
                )
                if len(found) >= limit:
                    return found
    return found


def register_urirun_framework_discovery_handler(
    bus: Any,
    registry: UnifiedRegistry | None = None,
    *,
    allowed_roles: Iterable[str] = ("assistant", "ops", "admin", "system"),
) -> str:
    """Register `proc://urirun/frameworks/list` so HeyAsa/OQLLM can inspect attached frameworks."""
    uri = "proc://urirun/frameworks/list"

    def _list(args: dict[str, Any], env: Any) -> dict[str, Any]:
        framework_filter = str(args.get("framework") or "").strip().lower()
        entries: list[dict[str, Any]] = []
        if registry is not None:
            ctx = AccessContext(
                principal=str(getattr(env, "actor", "assistant")),
                roles=frozenset(getattr(env, "roles", ("assistant",)) or ("assistant",)),
                groups=frozenset(),
                max_sensitivity="internal",
            )
            for item in registry.search(ctx, kind="uri", system=framework_filter or None, limit=500):
                meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
                if meta.get("source") != "urirun-contract":
                    continue
                entries.append(
                    {
                        "uri": item.get("address"),
                        "framework": item.get("system"),
                        "owner": item.get("owner"),
                        "effects": list(item.get("effects") or ()),
                        "sensitivity": item.get("sensitivity"),
                        "revision": item.get("revision"),
                    }
                )
        roots_arg = args.get("roots")
        discovered = discover_urirun_manifests(roots_arg if isinstance(roots_arg, list) else None)
        if framework_filter:
            discovered = [d for d in discovered if d["framework"] == framework_filter]
        return {
            "schema": URIRUN_DISCOVERY_SCHEMA,
            "ok": True,
            "attached_count": len(entries),
            "attached": entries,
            "discovered_manifests": discovered,
            "supported_frameworks": sorted(FRAMEWORK_PROFILES.keys()),
        }

    bus.register_handler(
        uri,
        _list,
        allowed_roles=tuple(allowed_roles),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    return uri


__all__ = [
    "AttachReceipt",
    "FRAMEWORK_PROFILES",
    "MANIFEST_FILENAMES",
    "URIBUS_ATTACH_SCHEMA",
    "URIRUN_DISCOVERY_SCHEMA",
    "attach_urirun_framework",
    "discover_urirun_manifests",
    "register_urirun_framework_discovery_handler",
    "resolve_framework_profile",
]
