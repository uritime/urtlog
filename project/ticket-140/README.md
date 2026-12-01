# Ticket 140: Bump uritime-urtlog version to 0.4.2 for validator-attested SDK and service release

- **ID**: ticket-140
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Bump package version in `VERSION` and `pyproject.toml` from `0.4.1` to `0.4.2`
to produce a clean Validator-attested `main` head carrying recent catalog
starvation (`#134`/`#137`) and D1 `choice`/`score`/`noul` (`#136`) fixes,
unblocking `maskservice-domains-telemetry-test.service`.

## Acceptance criteria

- [x] AC-01: `VERSION` and `pyproject.toml` are updated cleanly from `0.4.1` to `0.4.2`.
- [x] AC-02: Targeted release/version/catalog/uribus pytest suites pass cleanly.
- [x] AC-03: `./project/governance-check.sh --base origin/main` and `wellman check` pass.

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
| Estimated effort | 59 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
