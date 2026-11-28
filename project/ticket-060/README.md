# Ticket 060: Normalize volatile timestamps and IDs in failure fingerprints

- **ID**: ticket-060
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-28

## Goal and scope

Normalize volatile runtime tokens (ISO-8601 timestamps, UUIDs, Unix epoch timestamps,
and 12-40 character hex digests) inside `compute_failure_fingerprint` in
`src/urtlog/evaluation.py` so repeated identical blockers differing only by transient
deadlines, timestamps, run IDs, or commit SHAs deduplicate onto the same fingerprint
and reliably trip the failure circuit breaker.

## Acceptance criteria

- [x] AC-01: `tests/test_evaluation.py` verifies identical fingerprints for `willman` blockers differing only by Unix epoch deadlines, ISO-8601 timestamps, UUIDs, or hex SHAs, distinct fingerprints for distinct reason codes, and circuit-breaker tripping across differing deadlines.
- [x] AC-02: `PYTHONPATH=src pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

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
