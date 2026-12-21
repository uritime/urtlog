"""Polyglot URI/URN capability catalog resolving dockuri, paxlet, taskand, and local bindings."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import sqlite3
from typing import Any, Callable

from .dsl import OperationUri


@dataclass(frozen=True)
class ResolvedCapability:
    """Unified polyglot URI binding across dockuri, paxlet, taskand, and local files/services."""

    uri: str
    runtime: str  # "dockuri" | "paxlet" | "taskand" | "python" | "file" | "http"
    language: str  # "python" | "node" | "rust" | "shell" | "service"
    target: str  # file path, paxlet URN, or service endpoint
    effects: tuple[str, ...] = ("pure",)
    required_permissions: tuple[str, ...] = ()
    entrypoint: Path | None = None
    handler: Callable[[dict[str, Any], dict[str, bytes]], Any] | None = None
    version: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    advisory_permissions: tuple[str, ...] | None = None
    proposal_only: bool = False
    admission_owner: str | None = None


def _normalize_effects(raw: Any) -> tuple[str, ...]:
    if not raw:
        return ("pure",)
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
        return tuple(dict.fromkeys(parts)) or ("pure",)
    if isinstance(raw, (list, tuple, set, frozenset)):
        parts = [str(p).strip().lower() for p in raw if str(p).strip()]
        return tuple(dict.fromkeys(parts)) or ("pure",)
    return ("pure",)


def _paxlet_effects_from_permissions(perms: dict[str, Any]) -> tuple[str, ...]:
    effects: list[str] = []
    fs = perms.get("filesystem") if isinstance(perms.get("filesystem"), dict) else {}
    if fs.get("read"):
        effects.append("read")
    if fs.get("write"):
        effects.append("write")
    if perms.get("network"):
        effects.append("network")
    if perms.get("secrets"):
        effects.append("secret")
    return tuple(effects) if effects else ("pure",)


_DOCKURI_LANGUAGES = frozenset({"python", "node", "rust", "shell", "service"})


def _load_dockuri_sqlite_operations(path: Path) -> list[dict[str, Any]]:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        table = "operations" if "operations" in tables else ("procedures" if "procedures" in tables else None)
        if not table:
            return []
        return [dict(row) for row in conn.execute(f"SELECT * FROM {table}").fetchall()]
    finally:
        conn.close()


def _load_dockuri_json_operations(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        items = raw.get("operations") or raw.get("procedures") or ()
        return [item for item in items if isinstance(item, dict)]
    return []


def _load_dockuri_operations(path: Path) -> list[dict[str, Any]]:
    if path.suffix in {".sqlite", ".sqlite3", ".db"}:
        return _load_dockuri_sqlite_operations(path)
    return _load_dockuri_json_operations(path)


def _parse_dockuri_advisory_permissions(op: dict[str, Any]) -> tuple[str, ...] | None:
    if "advisory_permissions" not in op:
        return None
    memberships = op["advisory_permissions"]
    if not isinstance(memberships, list) or not memberships:
        raise ValueError("Dockuri advisory_permissions must be a nonempty list of membership names")
    if not all(isinstance(name, str) and name and name == name.strip() for name in memberships):
        raise ValueError("Dockuri advisory_permissions must be a nonempty list of membership names")
    return tuple(memberships)


def _parse_dockuri_admission_owner(op: dict[str, Any]) -> str | None:
    if "admission_owner" not in op or op["admission_owner"] is None:
        return None
    raw_owner = op["admission_owner"]
    if not isinstance(raw_owner, str) or not raw_owner.strip() or raw_owner != raw_owner.strip():
        raise ValueError("Dockuri admission_owner must be a nonempty trimmed string")
    return raw_owner


def _parse_dockuri_proposal_binding(
    op: dict[str, Any],
    advisory_permissions: tuple[str, ...] | None,
) -> tuple[bool, str | None]:
    raw_proposal = op.get("proposal_only", False)
    if not isinstance(raw_proposal, bool):
        raise ValueError("Dockuri proposal_only must be a boolean")
    admission_owner = _parse_dockuri_admission_owner(op)
    if raw_proposal and (admission_owner is None or advisory_permissions is None):
        raise ValueError("Dockuri proposal_only bindings require admission_owner and advisory_permissions")
    if admission_owner is not None and not raw_proposal:
        raise ValueError("Dockuri admission_owner is only valid for proposal_only bindings")
    return raw_proposal, admission_owner


def _resolve_dockuri_entrypoint_and_lang(op: dict[str, Any], registry_dir: Path) -> tuple[Path | None, str]:
    entry_raw = op.get("entry") or op.get("entrypoint") or op.get("script")
    entrypoint = (registry_dir / str(entry_raw)).resolve() if entry_raw else None
    lang = str(op.get("language") or op.get("runtime") or "python").lower()
    if lang not in _DOCKURI_LANGUAGES:
        lang = "python"
    return entrypoint, lang


def _build_dockuri_capability(op: dict[str, Any], registry_dir: Path) -> ResolvedCapability | None:
    uri = str(op.get("uri") or "").strip()
    if not uri:
        return None
    entrypoint, lang = _resolve_dockuri_entrypoint_and_lang(op, registry_dir)
    effects = _normalize_effects(op.get("effects"))
    advisory_permissions = _parse_dockuri_advisory_permissions(op)
    proposal_only, admission_owner = _parse_dockuri_proposal_binding(op, advisory_permissions)
    return ResolvedCapability(
        uri=uri,
        runtime="dockuri",
        language=lang,
        target=str(entrypoint or op.get("target") or uri),
        effects=effects,
        required_permissions=("dockuri:call",),
        entrypoint=entrypoint,
        version=str(op.get("version") or "") or None,
        metadata={"status": op.get("status", "declared")},
        advisory_permissions=advisory_permissions,
        proposal_only=proposal_only,
        admission_owner=admission_owner,
    )


class PolyglotUriCatalog:
    """Resolve `proc://`, `urn:paxlet:...`, `paxlet://`, `taskand://`, and `file://` addresses without ambient execution."""

    def __init__(self) -> None:
        self._entries: dict[str, ResolvedCapability] = {}
        self._conflicts: set[str] = set()

    def register(self, cap: ResolvedCapability) -> None:
        previous = self._entries.get(cap.uri)
        if previous is not None and previous != cap:
            self._conflicts.add(cap.uri)
        self._entries[cap.uri] = cap

    def advisory_binding(self, uri: str) -> ResolvedCapability | None:
        """Return a single exact local binding for advisory qualification."""
        if uri in self._conflicts:
            return None
        return self._entries.get(uri)

    def register_python(
        self,
        uri: str,
        handler: Callable[[dict[str, Any], dict[str, bytes]], Any],
        *,
        runtime: str = "dockuri",
        effects: tuple[str, ...] = ("pure",),
        required_permissions: tuple[str, ...] = (),
        version: str | None = None,
    ) -> ResolvedCapability:
        cap = ResolvedCapability(
            uri=uri,
            runtime=runtime,
            language="python",
            target=f"python:{getattr(handler, '__name__', 'callable')}",
            effects=_normalize_effects(effects),
            required_permissions=tuple(required_permissions),
            handler=handler,
            version=version,
        )
        self.register(cap)
        return cap

    def load_paxlet_registry(self, registry_json: Path | str) -> int:
        """Load real `paxlet/0.1` `registry/local.json` and each referenced `paxlet.json` manifest."""
        reg_path = Path(registry_json).resolve()
        data = json.loads(reg_path.read_text(encoding="utf-8"))
        entries = data.get("entries") or {}
        registered = 0
        for urn, versions in entries.items():
            if not isinstance(versions, list) or not versions:
                continue
            latest = versions[-1]
            if not isinstance(latest, dict):
                continue
            raw_uri = str(latest.get("uri") or "")
            version = str(latest.get("version") or "0.0.0")
            rel = raw_uri[5:] if raw_uri.startswith("file:") else raw_uri
            paxlet_dir = (reg_path.parent / rel).resolve()
            manifest_path = paxlet_dir / "paxlet.json"
            if not manifest_path.is_file():
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
            effects = _paxlet_effects_from_permissions(perms)
            bindings = [str(b) for b in (manifest.get("bindings") or ()) if isinstance(b, str)]
            actions = manifest.get("actions") if isinstance(manifest.get("actions"), dict) else {}
            for idx, (action_name, action_spec) in enumerate(actions.items()):
                if not isinstance(action_spec, dict):
                    continue
                rt = action_spec.get("runtime") if isinstance(action_spec.get("runtime"), dict) else {}
                lang = str(rt.get("type") or "python").lower()
                entry_rel = str(rt.get("entry") or "")
                entrypoint = (paxlet_dir / entry_rel).resolve() if entry_rel else None
                aliases = [f"{urn}:{action_name}"]
                if idx == 0 or len(actions) == 1:
                    aliases.append(urn)
                for b in bindings:
                    aliases.append(f"{b.rstrip('/')}/{action_name}")
                    if idx == 0 or len(actions) == 1:
                        aliases.append(b.rstrip("/"))
                for alias in dict.fromkeys(aliases):
                    self.register(
                        ResolvedCapability(
                            uri=alias,
                            runtime="paxlet",
                            language=lang,
                            target=str(entrypoint or paxlet_dir),
                            effects=effects,
                            required_permissions=("paxlet:run",),
                            entrypoint=entrypoint,
                            version=version,
                            metadata={"paxlet_urn": urn, "action": action_name, "manifest": str(manifest_path)},
                        )
                    )
                    registered += 1
        return registered

    def load_dockuri_registry(self, registry_path: Path | str) -> int:
        """Load trusted Dockuri descriptors from JSON or SQLite.

        A JSON descriptor with a nonempty `advisory_permissions` list creates
        an advisory-only binding that cannot resolve for execution.
        """
        path = Path(registry_path).resolve()
        registered = 0
        for op in _load_dockuri_operations(path):
            cap = _build_dockuri_capability(op, path.parent)
            if cap is None:
                continue
            self.register(cap)
            registered += 1
        return registered

    def load_taskand_catalog(self, catalog_path: Path | str) -> int:
        """Load `taskand` `proc-catalog.json` (`proc://taskand.dev/.../vN`) into the catalog."""
        path = Path(catalog_path).resolve()
        raw = json.loads(path.read_text(encoding="utf-8"))
        items = (
            raw
            if isinstance(raw, list)
            else (raw.get("procedures") or raw.get("operations") or raw.get("entries") or ())
        )
        registered = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            uri = str(item.get("uri") or "").strip()
            if not uri:
                continue
            entry_raw = item.get("entry") or item.get("entrypoint") or item.get("module")
            entrypoint = (path.parent / str(entry_raw)).resolve() if entry_raw else None
            lang = str(item.get("language") or ("node" if str(entry_raw or "").endswith((".mjs", ".js")) else "python")).lower()
            effects = _normalize_effects(item.get("effects") or ("read",))
            perms = tuple(str(p) for p in (item.get("permissions") or ("taskand:dispatch",)))
            cap = ResolvedCapability(
                uri=uri,
                runtime="taskand",
                language=lang,
                target=str(entrypoint or item.get("target") or uri),
                effects=effects,
                required_permissions=perms,
                entrypoint=entrypoint,
                version=str(item.get("version") or "") or None,
                metadata={"roles": list(item.get("roles") or ())},
            )
            self.register(cap)
            registered += 1
            if uri.startswith("proc://taskand.dev/"):
                shorthand = "taskand://" + uri[len("proc://taskand.dev/") :]
                self.register(
                    ResolvedCapability(
                        uri=shorthand,
                        runtime=cap.runtime,
                        language=cap.language,
                        target=cap.target,
                        effects=cap.effects,
                        required_permissions=cap.required_permissions,
                        entrypoint=cap.entrypoint,
                        version=cap.version,
                        metadata={**cap.metadata, "canonical_uri": uri},
                    )
                )
        return registered

    def list_uris(self) -> list[str]:
        return sorted(self._entries)

    def resolve(self, uri_or_urn: str, *, strict: bool = False) -> ResolvedCapability:
        base = uri_or_urn.split("?", 1)[0]
        capability = self._entries.get(uri_or_urn) or self._entries.get(base)
        if capability is not None:
            if capability.advisory_permissions is not None or capability.proposal_only:
                raise KeyError(f"advisory-only URI/URN capability: {uri_or_urn}")
            return capability
        if strict:
            raise KeyError(f"unregistered URI/URN capability (strict): {uri_or_urn}")
        if base.startswith("urn:paxlet:"):
            parts = base.split(":")
            action = parts[-1] if len(parts) >= 4 else "run"
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="paxlet",
                language="python",
                target=f"paxlet://{':'.join(parts[2:])}/{action}",
                effects=("pure",),
                required_permissions=("paxlet:resolve",),
            )
        if base.startswith("taskand://"):
            op = OperationUri.parse(base)
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="taskand",
                language="node",
                target=f"generated/{op.process}/bin.mjs",
                effects=("read",),
                required_permissions=("taskand:dispatch",),
            )
        if base.startswith("proc://"):
            op = OperationUri.parse(base)
            return ResolvedCapability(
                uri=uri_or_urn,
                runtime="dockuri",
                language="python",
                target=f"{op.service}:{op.process}.{op.action}",
                effects=("pure",),
                required_permissions=("dockuri:call",),
            )
        raise KeyError(f"unregistered URI/URN capability: {uri_or_urn}")
