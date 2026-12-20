# Ticket 271: URTLog OpenTelemetry mapping and streaming JSONL quarantine

- **ID**: ticket-271
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-014 payload-free deterministic trace/span mapping with optional
exporter, and LOG-013 streaming JSONL import/export with checksums, quarantine
of corrupted lines and resumable checkpoints.

## Acceptance criteria

- [ ] AC-01: Trace/span mapping carries identifiers, status and timing without raw payloads or secrets; optional exporter is injectable.
- [ ] AC-02: Streaming JSONL import/export quarantines corrupted lines, verifies checksums, and resumes from a committed offset.
- [ ] AC-03: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
