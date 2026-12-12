# Ticket 208: Accept extension fields and quarantine unrecognized delivery observation states

- **ID**: ticket-208
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-12

## Goal and scope

Producers evolve their observations: a source adds a field or reports a state the delivery catalog does not know yet. The classifier previously rejected the whole request, so one uncertain producer blocked classification of every other source.

Accept bounded extension fields without echoing their values, canonicalize state spelling by case, and classify an unrecognized state as a quarantined `delivery_state_unrecognized` finding owned by the observer. Publish a catalog digest so consumers can pin the vocabulary generation.

`SESSION_EXECUTION_AUTHORIZATION` — the owner asked to make current projects resilient to schema and naming changes and to continue the repair.

## Acceptance criteria

- [x] AC-01: Observation extension fields are accepted within a bounded field/byte budget and represented by a sorted key list and SHA-256 digest, never by echoed values.
- [x] AC-02: An unrecognized state no longer raises; it becomes a quarantined `delivery_state_unrecognized` finding for the `observer` after known blockers, and state spelling is case-folded.
- [x] AC-03: Catalog and classification carry the same versioned digest and the extension/unknown-state policy; existing classification, triage and facade tests stay green.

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
