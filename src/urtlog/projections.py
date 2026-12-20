"""Versioned deterministic CQRS projection engine for URTLog (LOG-009).

A projection is a pure ``apply(state, record) -> state`` function over an
ordered event stream.  Checkpoints hold the last applied sequence, event count
and canonical state digest so a rebuilt projection can be compared with a
checkpointed or snapshotted one.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Callable, Iterable, Mapping

CHECKPOINT_SCHEMA = "uritime.urtlog.projection-checkpoint/v1"
PROJECTION_SCHEMA = "uritime.urtlog.projection/v1"


class ProjectionError(ValueError):
    """Invalid projection specification, state or checkpoint."""


def _state_digest(state: Any) -> str:
    try:
        raw = json.dumps(
            state,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProjectionError("Projection state must be deterministic JSON") from exc
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _record_seq(record: Mapping[str, Any], fallback: int) -> int:
    value = record.get("seq")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    value = record.get("sequence")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return fallback


@dataclass(frozen=True)
class ProjectionSpec:
    """Closed projection definition; ``apply`` must be pure and deterministic."""

    name: str
    version: int
    apply: Callable[[Any, Mapping[str, Any]], Any]
    initial_state: Any = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ProjectionError("Projection name must be a non-empty string")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ProjectionError("Projection version must be an integer >= 1")
        if not callable(self.apply):
            raise ProjectionError("Projection apply must be callable")
        _state_digest(self.initial_state)


@dataclass(frozen=True)
class ProjectionCheckpoint:
    """Immutable, verifiable checkpoint for one projection version."""

    name: str
    version: int
    last_seq: int | None
    applied_count: int
    state: Any
    state_digest: str
    schema: str = CHECKPOINT_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != CHECKPOINT_SCHEMA:
            raise ProjectionError("Unsupported checkpoint schema")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ProjectionError("Checkpoint name must be a non-empty string")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ProjectionError("Checkpoint version must be an integer >= 1")
        if self.last_seq is not None and (
            isinstance(self.last_seq, bool) or not isinstance(self.last_seq, int) or self.last_seq < 0
        ):
            raise ProjectionError("Checkpoint last_seq must be a non-negative integer or None")
        if isinstance(self.applied_count, bool) or not isinstance(self.applied_count, int) or self.applied_count < 0:
            raise ProjectionError("Checkpoint applied_count must be a non-negative integer")
        if self.state_digest != _state_digest(self.state):
            raise ProjectionError("Checkpoint state_digest does not match state")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "name": self.name,
            "version": self.version,
            "last_seq": self.last_seq,
            "applied_count": self.applied_count,
            "state": copy.deepcopy(self.state),
            "state_digest": self.state_digest,
        }

    def to_snapshot_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ProjectionCheckpoint":
        if not isinstance(data, Mapping) or data.get("schema") != CHECKPOINT_SCHEMA:
            raise ProjectionError("Expected a projection checkpoint mapping")
        return cls(
            name=data.get("name"),
            version=data.get("version"),
            last_seq=data.get("last_seq"),
            applied_count=data.get("applied_count"),
            state=copy.deepcopy(data.get("state")),
            state_digest=data.get("state_digest") or "",
        )

    @classmethod
    def from_snapshot_bytes(cls, raw: bytes | str) -> "ProjectionCheckpoint":
        try:
            text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
            data = json.loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProjectionError("Invalid projection snapshot encoding") from exc
        if not isinstance(data, Mapping):
            raise ProjectionError("Projection snapshot must be a JSON object")
        return cls.from_dict(data)


def _ordered_records(records: Iterable[Mapping[str, Any]]) -> list[tuple[int, int, Mapping[str, Any]]]:
    items: list[tuple[int, int, Mapping[str, Any]]] = []
    all_sequenced = True
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise ProjectionError("Projection records must be mappings")
        seq = record.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int):
            all_sequenced = False
        items.append((_record_seq(record, index), index, record))
    if all_sequenced:
        items.sort(key=lambda item: (item[0], item[1]))
    return items


class ProjectionEngine:
    """Incremental projection with versioned checkpoints and deterministic rebuild."""

    def __init__(self, spec: ProjectionSpec) -> None:
        self.spec = spec
        self.reset()

    @property
    def state(self) -> Any:
        return copy.deepcopy(self._state)

    @property
    def last_seq(self) -> int | None:
        return self._last_seq

    @property
    def applied_count(self) -> int:
        return self._applied_count

    def reset(self) -> None:
        self._state = copy.deepcopy(self.spec.initial_state)
        self._last_seq: int | None = None
        self._applied_count = 0

    def apply_events(self, records: Iterable[Mapping[str, Any]]) -> int:
        """Apply ordered records with seq greater than the loaded checkpoint."""
        applied = 0
        for seq, _index, record in _ordered_records(records):
            if self._last_seq is not None and seq <= self._last_seq:
                continue
            next_state = self.spec.apply(self._state, record)
            if next_state is None:
                raise ProjectionError("Projection apply must return the next state")
            self._state = next_state
            self._last_seq = seq if self._last_seq is None else max(self._last_seq, seq)
            self._applied_count += 1
            applied += 1
        return applied

    def checkpoint(self) -> ProjectionCheckpoint:
        state = copy.deepcopy(self._state)
        return ProjectionCheckpoint(
            name=self.spec.name,
            version=self.spec.version,
            last_seq=self._last_seq,
            applied_count=self._applied_count,
            state=state,
            state_digest=_state_digest(state),
        )

    def load_checkpoint(self, checkpoint: ProjectionCheckpoint | Mapping[str, Any] | bytes | str) -> None:
        if isinstance(checkpoint, (bytes, bytearray, str)):
            loaded = ProjectionCheckpoint.from_snapshot_bytes(checkpoint)
        elif isinstance(checkpoint, Mapping):
            loaded = ProjectionCheckpoint.from_dict(checkpoint)
        elif isinstance(checkpoint, ProjectionCheckpoint):
            loaded = checkpoint
        else:
            raise ProjectionError("Unsupported checkpoint value")
        if loaded.name != self.spec.name:
            raise ProjectionError(f"Projection name mismatch: {loaded.name!r} != {self.spec.name!r}")
        if loaded.version != self.spec.version:
            raise ProjectionError(f"Projection version mismatch: {loaded.version} != {self.spec.version}")
        self._state = copy.deepcopy(loaded.state)
        self._last_seq = loaded.last_seq
        self._applied_count = loaded.applied_count

    def rebuild(self, records: Iterable[Mapping[str, Any]]) -> ProjectionCheckpoint:
        self.reset()
        self.apply_events(records)
        return self.checkpoint()

    def compare_with_rebuild(self, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
        current = self.checkpoint()
        rebuilt = ProjectionEngine(self.spec).rebuild(records)
        current_digest = current.state_digest
        rebuilt_digest = rebuilt.state_digest
        equivalent = (
            current_digest == rebuilt_digest
            and current.last_seq == rebuilt.last_seq
            and current.applied_count == rebuilt.applied_count
        )
        return {
            "schema": PROJECTION_SCHEMA,
            "name": self.spec.name,
            "version": self.spec.version,
            "equivalent": equivalent,
            "current_digest": current_digest,
            "rebuilt_digest": rebuilt_digest,
            "current_last_seq": current.last_seq,
            "rebuilt_last_seq": rebuilt.last_seq,
            "current_applied_count": current.applied_count,
            "rebuilt_applied_count": rebuilt.applied_count,
        }


def run_projection(spec: ProjectionSpec, records: Iterable[Mapping[str, Any]]) -> ProjectionCheckpoint:
    """Convenience one-shot deterministic rebuild."""
    return ProjectionEngine(spec).rebuild(records)


__all__ = [
    "CHECKPOINT_SCHEMA",
    "PROJECTION_SCHEMA",
    "ProjectionCheckpoint",
    "ProjectionEngine",
    "ProjectionError",
    "ProjectionSpec",
    "run_projection",
]
