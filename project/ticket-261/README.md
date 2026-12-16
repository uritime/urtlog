# Ticket 261: Verify UriBus operation previews without dispatch or intent records

- **ID**: ticket-261
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-16

## Goal and scope

PLF-033 covers read-only verification of the currently authorized URTLog operation binding.

## Acceptance criteria

- [x] AC-01: The loopback API can verify a catalog-bound operation without dispatch or a ledger write. Changed permissions, expiry and unknown operations fail closed.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->

## Local preview contract

`GET /v1/poa/registry?view=apifit` retrieves the current caller-scoped discovery
snapshot without creating a UriBus intent. Supply its `catalogDigest` as
`catalog_digest`, and the selected entry as `operation_id` and `uri`, to
`GET /v1/poa/preview`. If discovery used a smaller `limit`, use the same
limit when verifying it. The preview response carries the verified operation,
revision, digest and expiry, with both execution flags false. The endpoint
accepts binding identifiers and consumes no operation arguments.

A changed snapshot or caller visibility requires a fresh discovery. An unknown
URI or ID in the current snapshot is unavailable. The loopback host applies
the existing catalog access checks. Any later execution request has to use
the independently authorized runtime path. The preview creates no receipt,
intent, log or approval, and can be reverted with no data migration.
