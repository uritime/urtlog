"""Deterministic versioned schema upcast chain for URTLog (LOG-002).

Migrations are explicit one-hop functions between named schemas.  The chain
rejects duplicate/ambiguous branches and cycles, never mutates input records
and can be pointed at the current record schema.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from .dsl import KIND_ALIASES, SCHEMA as CURRENT_RECORD_SCHEMA, parse_utc_us

SCHEMA = "uritime.urtlog.upcast/v1"


class UpcastError(ValueError):
    """Invalid migration chain, schema or record."""


@dataclass(frozen=True)
class MigrationStep:
    source_schema: str
    target_schema: str
    migrate: Callable[[Mapping[str, Any]], Mapping[str, Any]]

    def __post_init__(self) -> None:
        for label, value in (("source_schema", self.source_schema), ("target_schema", self.target_schema)):
            if not isinstance(value, str) or not value.strip():
                raise UpcastError(f"{label} must be a non-empty string")
        if self.source_schema == self.target_schema:
            raise UpcastError("Migration source and target schemas must differ")
        if not callable(self.migrate):
            raise UpcastError("Migration migrate must be callable")


def extract_schema(record: Mapping[str, Any]) -> str:
    """Return explicit ``schema`` or map ``schema_version`` to record schema vN."""
    if not isinstance(record, Mapping):
        raise UpcastError("record must be a mapping")
    schema = record.get("schema")
    if isinstance(schema, str) and schema.strip():
        return schema.strip()
    version = record.get("schema_version")
    if isinstance(version, (str, int)) and not isinstance(version, bool) and str(version).strip():
        text = str(version).strip()
        if text.startswith("v"):
            return f"uritime.urtlog.record/{text}"
        return f"uritime.urtlog.record/v{text}"
    raise UpcastError("record is missing schema/schema_version")


class SchemaUpcastChain:
    """Deterministic one-hop-per-schema migration graph."""

    def __init__(
        self,
        steps: Iterable[MigrationStep] = (),
        *,
        current_schema: str | None = None,
    ) -> None:
        if current_schema is not None and (not isinstance(current_schema, str) or not current_schema.strip()):
            raise UpcastError("current_schema must be a non-empty string or None")
        self.current_schema = current_schema
        self._steps: dict[str, MigrationStep] = {}
        for step in steps:
            self.add(step)

    @property
    def steps(self) -> tuple[MigrationStep, ...]:
        return tuple(self._steps[key] for key in sorted(self._steps))

    def add(self, step: MigrationStep) -> "SchemaUpcastChain":
        if not isinstance(step, MigrationStep):
            raise UpcastError("step must be a MigrationStep")
        if step.source_schema in self._steps:
            raise UpcastError(f"ambiguous migration branch for {step.source_schema!r}")
        if step.target_schema == step.source_schema:
            raise UpcastError("migration cannot target its own source schema")
        cursor = step.target_schema
        seen: set[str] = set()
        while cursor in self._steps:
            if cursor in seen:
                raise UpcastError("migration cycle detected")
            seen.add(cursor)
            cursor = self._steps[cursor].target_schema
            if cursor == step.source_schema:
                raise UpcastError("migration cycle detected")
        self._steps[step.source_schema] = step
        return self

    def register(
        self,
        source_schema: str,
        target_schema: str,
        migrate: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    ) -> "SchemaUpcastChain":
        return self.add(MigrationStep(source_schema, target_schema, migrate))

    def plan(self, source_schema: str, target_schema: str | None = None) -> list[str]:
        target = self._target(target_schema)
        current = _schema_name(source_schema, "source_schema")
        path: list[str] = []
        seen: set[str] = set()
        while current != target:
            if current in seen:
                raise UpcastError("migration cycle detected")
            seen.add(current)
            step = self._steps.get(current)
            if step is None:
                raise UpcastError(f"no migration path from {current!r} to {target!r}")
            path.append(current)
            current = step.target_schema
        return path + [target]

    def _target(self, target_schema: str | None) -> str:
        target = self.current_schema if target_schema is None else target_schema
        if target is None:
            raise UpcastError("target_schema is required when current_schema is not configured")
        return _schema_name(target, "target_schema")

    def upcast(self, record: Mapping[str, Any], *, target_schema: str | None = None) -> dict[str, Any]:
        if not isinstance(record, Mapping):
            raise UpcastError("record must be a mapping")
        target = self._target(target_schema)
        source = extract_schema(record)
        current = copy.deepcopy(dict(record))
        current_schema = source
        seen: set[str] = set()
        while current_schema != target:
            if current_schema in seen:
                raise UpcastError("migration cycle detected")
            seen.add(current_schema)
            step = self._steps.get(current_schema)
            if step is None:
                raise UpcastError(f"no migration path from {current_schema!r} to {target!r}")
            migrated = step.migrate(copy.deepcopy(current))
            if not isinstance(migrated, Mapping):
                raise UpcastError(f"migration {current_schema!r} must return a mapping")
            current = copy.deepcopy(dict(migrated))
            declared = current.get("schema")
            if declared is not None and declared != step.target_schema:
                raise UpcastError(
                    f"migration {current_schema!r} returned schema {declared!r}, expected {step.target_schema!r}"
                )
            if declared is None:
                current["schema"] = step.target_schema
            current_schema = step.target_schema
        return current

    def upcast_with_report(self, record: Mapping[str, Any], *, target_schema: str | None = None) -> dict[str, Any]:
        source = extract_schema(record)
        target = self._target(target_schema)
        passed = self.plan(source, target)
        return {
            "schema": SCHEMA,
            "source_schema": source,
            "target_schema": target,
            "path": passed,
            "record": self.upcast(record, target_schema=target),
        }


def _schema_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise UpcastError(f"{label} must be a non-empty string")
    return value.strip()


def _legacy_v1_to_v2(record: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(dict(record))
    event_id = result.get("event_id") or result.get("id") or result.get("eventUrn")
    if not isinstance(event_id, str) or not event_id.strip():
        raise UpcastError("legacy v1 record requires event_id/id/eventUrn")
    result["event_id"] = event_id.strip()

    raw_kind = result.get("kind")
    if isinstance(raw_kind, str) and raw_kind.strip():
        mapped = KIND_ALIASES.get(raw_kind.strip().upper(), raw_kind.strip().lower())
        result["kind"] = mapped
    else:
        result["kind"] = "log"

    raw_uri = result.get("uri")
    if not isinstance(raw_uri, (str, Mapping)):
        raw_uri = result.get("uri_raw")
    if isinstance(raw_uri, str) and raw_uri.strip():
        result["uri"] = {"raw": raw_uri.strip()}
    elif not isinstance(raw_uri, Mapping):
        raise UpcastError("legacy v1 record requires uri/uri_raw")

    if not isinstance(result.get("urt"), Mapping):
        at_us = result.get("at_us")
        if isinstance(at_us, int) and not isinstance(at_us, bool):
            result["urt"] = {"at_us": at_us}
        else:
            raw_time = result.get("occurred_at") or result.get("occurredAt") or result.get("at")
            if not isinstance(raw_time, str) or not raw_time.strip():
                raise UpcastError("legacy v1 record requires urt or a timestamp")
            try:
                result["urt"] = {"at_us": parse_utc_us(raw_time.strip())}
            except (TypeError, ValueError, OverflowError) as exc:
                raise UpcastError("legacy v1 timestamp is invalid") from exc

    result.setdefault("source", "urtlog")
    status_defaults = {
        "intent": "planned",
        "template": "active",
        "trigger": "armed",
        "sensor": "ok",
        "contract": "proposed",
        "log": "succeeded",
    }
    result.setdefault("status", status_defaults.get(result["kind"], "succeeded"))
    if not isinstance(result.get("metadata"), Mapping):
        result["metadata"] = {}
    result["schema"] = CURRENT_RECORD_SCHEMA
    result.pop("schema_version", None)
    return result


def default_record_chain() -> SchemaUpcastChain:
    """Return a fresh chain that migrates historical URTLog v1 records to current v2."""
    return SchemaUpcastChain(
        [MigrationStep("uritime.urtlog.record/v1", CURRENT_RECORD_SCHEMA, _legacy_v1_to_v2)],
        current_schema=CURRENT_RECORD_SCHEMA,
    )


__all__ = [
    "CURRENT_RECORD_SCHEMA",
    "MigrationStep",
    "SCHEMA",
    "SchemaUpcastChain",
    "UpcastError",
    "default_record_chain",
    "extract_schema",
]
