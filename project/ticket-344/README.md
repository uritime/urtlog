# Ticket 344: Reconcile a two-node delivery from recovered URI Bus acknowledgements (PLF-44700)

- **ID**: ticket-344
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-02

## Goal and scope

Follow PLF-44700 (uritime/urtlog#370) and PW-008 (#362). Reconcile the policy-visible URI Bus pilot evidence after journal replay. The integration document has separate ownership under PLF-44721. Use only isolated local stores. No production service or remote node operations.

## Acceptance criteria

- [x] AC-01: Testy izolowane potwierdzają wznowienie bez utraty/duplikacji i brak sukcesu przy braku ACK.
- [x] AC-02: Zgodność z PLF-26017 (uritime/urtlog#362) oraz wspólnym correlation ID z URI Bus i Reactor.
- [x] AC-03: Brak zmian w aktywnej usłudze uritime-urtlog-api.service i brak operacji na heyasa-mini-pc.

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
