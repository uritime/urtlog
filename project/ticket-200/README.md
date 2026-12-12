# Ticket 200: Standardize delivery triage procedures on UriBus

- **ID**: ticket-200
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Standardize how Heyasa, Willman, Planfile, OneDev, Validator and UriPot describe the work remaining on a pull request. Each observation carries its source, repository, PR number, exact head and base, UTC timestamp and optional evidence reference.

## Acceptance criteria

- [x] UriBus exposes the versioned vocabulary, classification of one PR and grouping of up to 25 PRs.
- [x] A queue index failure, a ready repair, a writer claim, a running worker, a red or missing check and a missing review remain distinguishable.
- [x] A head or base mismatch excludes evidence from current decisions. Terminal readback distinguishes independent Validator merge, manual owner override, unverified merge and closure without merge.
- [x] Read-only evidence and next-action codes flow through existing UriBus access and audit controls.

`SESSION_EXECUTION_AUTHORIZATION` — the user requested standardized UriBus delivery processes and terminology on 2026-12-12.

## UriBus procedures

| URI | Input | Result |
|---|---|---|
| `proc://uribus/delivery/catalog` | Empty object | Versioned source states, reason codes, owners and next-action codes |
| `proc://uribus/delivery/classify` | One `subject` and an `observations` object keyed by source | Primary finding, independent findings, current observations and stale observations |
| `proc://uribus/delivery/triage` | An `items` array of 1–25 classify inputs | Individual classifications with groups by primary owner and reason |

Call these procedures through `POST /v1/uribus/call` with the usual UriBus identity and role. A subject has `repository`, `pull_request`, `head_sha` and `base_sha`. Each observation repeats that subject and supplies `state`, `observed_at` and optionally `evidence_ref`. A recurring collector uses the standard idempotency bucket of at least 60 seconds.

## Producer and consumer responsibilities

- GitHub supplies the current head, base and PR state. A conflict routes to branch repair. The terminal actor determines merge provenance.
- Planfile queue discovery and ticket status are separate observations. `planfile_queue.index_stale` routes to the index owner even when `planfile.ready` confirms a ticket exists. A claim and a running attempt have separate states.
- Willman reports writer and capacity deferrals. OneDev reports its own queue, execution or input-pin failure. `checks.passed` means all checks required by the protected repository policy passed for the exact subject.
- Validator supplies independent review and publication state. `publication_policy.admitted` is a distinct observation about the repository and route. Callers need positive current evidence for policy, checks and review before projecting publication readiness.
- Heyasa and UriPot can group the result by `owner` and `reason_code`. An owning controller revalidates the evidence before carrying out `next_action`. Classifications carry `execution_authorized: false`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
