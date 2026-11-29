# Ticket 062: Add EventOps mesh communication, command-reply, telemetry liveness, blob guard, and priority lanes

- **ID**: ticket-062
- **Owner**: agent:antigravity
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` from owner request to improve `urtlog` for EventOps PL 0.5.0 mesh communication and architecture atoms.
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Extend `urtlog` so EventOps PL 0.5.0 and sibling mesh systems can use canonical URTLog primitives directly without schema or architecture mismatches:

1. **Backward-compatible `DataRef` & `UrtEventRecord.from_dict` (`src/urtlog/dsl.py`)**: support optional `media_type`/`size_bytes` for large object/audio/video references and lossless deserialization of both canonical `v2` dicts and EventOps wire camelCase/`LOG`/`PLAN` dicts.
2. **Mesh communication module (`src/urtlog/mesh_comm.py`)**:
   - RFC 6920 `normalize_ni_sha256()` + 64 KiB `enforce_inline_payload_limit()` (`PayloadTooLargeError`, HTTP 413) + `build_blob_ref()`,
   - 9-lane classifier (`poa_bus_subject`, `urt_bus_subject`, `classify_mesh_subject`) + `PriorityLaneQueue` ensuring `P0_ALARM` / `P1_COMMAND` preempt `P5_TELEMETRY` heartbeats,
   - `CommandEnvelope` & `CommandReply` request-reply contract with `freshness`/`placement` and URT projection,
   - `TelemetryWindow` with in-memory last-value ingestion, default `ALIVE` state, and home-node-only `ALIVE <-> SILENT` transition emission,
   - `MeshControlState` for peer announce TTL, `contractsDigest` skew detection, lifecycle single-writer vs append-only stream ownership, and bounded `LOG security` aggregation,
   - fail-closed `adapt_evops_records` and `adapt_evops_sqlite`.
3. **Evaluation rules & CLI ingest (`src/urtlog/evaluation.py`, `src/urtlog/cli.py`, `src/urtlog/__init__.py`)**: classify mesh failures (`PAYLOAD_TOO_LARGE`, `CONTRACT_SKEW`, `MESH_STALE`, `STREAM_OWNER_UNAVAILABLE`, `DEV-SILENT`) and add `urtlog ingest --source evops`.

## Acceptance criteria

- [x] AC-01: `tests/test_mesh_comm.py` verifies EventOps v2 roundtrip, 64 KiB guard, `CommandEnvelope`/`CommandReply`, `TelemetryWindow`, `PriorityLaneQueue` preemption of heartbeats by alarms/commands, `MeshControlState` skew/fencing/security notes, failure classification, and `--source evops` JSON/JSONL/SQLite ingest.
- [x] AC-02: Full `pytest` suite, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
