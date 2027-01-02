# Ticket 345: Document replay and two-node pilot delivery evidence (PLF-44721)

- **ID**: ticket-345
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-02

## Goal and scope

PLF-44721 (uritime/urtlog#372) documents the offline results of PLF-44700 (#373). Distinguish an observed delivery from the independent evidence required for the physical pilot and any Reactor effects. Docs only.

## Acceptance criteria

- [x] AC-01: Bind the exact reviewed application revision and the matching URI Bus and Reactor contracts. Explain how an offline recovery was tested and which evidence supports each conclusion.
- [x] AC-02: State results and limits for missing ACK, deduplication, event identity, two-node correlation and projection replay. Distinguish an observed delivery from proof of the Reactor effect.
- [ ] AC-03: Comply with the repository documentation format. No deployment, network pilot or production approval.

The analysis body uses the prepared Docs v2 placement. The sole open Docs finding is the mandatory index link owned by PLF-44726. Keep PLF-44721 in review until both independent changes and the full Docs completion result are verified.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
