# Ticket 221: Add a transparent CONTRACT record kind to the URTLog DSL

- **ID**: ticket-221
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Add a first-class `contract` record kind and `CONTRACT` DSL statement alongside
`LOG`, `PLAN`, `TEMPLATE`, `TRIGGER` and `SENSOR`. A contract names its parties,
a content digest, term references, effective/expiry times and an optional
predecessor. It is an inert, queryable declaration: it does not grant execution,
sync, review or merge authority.

The record is transparent by construction: the identity, digest, parties, term
references and lifecycle status are indexed and queryable; raw term text stays
in an access-controlled URN/URI or vault and is not required in the event.
`CONTRACT` is not a substitute for `CONFIG`; configuration remains a separate
record/namespace concern.

## Acceptance criteria

- [x] AC-01: `CONTRACT` parses and round-trips as a validated record kind with
      `draft`, `proposed`, `active`, `superseded`, `revoked`, `expired` and
      `canceled` statuses.
- [x] AC-02: A valid contract requires a bounded `CONTRACT(id, digest, parties,
      terms, effective, expires, supersedes)` block; missing blocks, invalid
      digests, raw free-text terms, bad timestamps and unsupported statuses fail
      closed.
- [x] AC-03: Contract records are indexed, queryable and retain the existing
      ACL/table labels; the contract metadata is preserved through `from_dict`
      and `to_dsl`.
- [x] AC-04: URI Bus client and table-view kind mappings recognize `contract`.
- [x] AC-05: The full suite passes and managed governance reports `GOV-PASS`.

## Validation

```bash
python3 -m pytest -q
./project/governance-check.sh
```

## Authority boundary

This ticket only adds an inert URTLog/UriBus taxonomy and validation. It does
not add a `CONFIG` record kind, change any existing contract source, grant
permissions, or deploy a runtime.
