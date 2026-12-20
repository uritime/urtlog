# Ticket 269: URTLog hardening: causality, bitemporal replay and append-only corrections

- **ID**: ticket-269
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-007 deterministic causality audit, LOG-008 bitemporal replay and
LOG-010 append-only correction/supersession helpers as additive URTLog modules.
Existing stored records and public interfaces are not mutated.

## Acceptance criteria

- [ ] AC-01: Causality audit reports correlation/causation/aggregate consistency and orphan records deterministically.
- [ ] AC-02: Bitemporal replay separates event time from knowledge time and exposes late events when knowledge advances.
- [ ] AC-03: Corrections and supersessions append new records without mutating the original fact and resolve deterministically.
- [ ] AC-04: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user request of 2026-12-19 explicitly directs executing this audit and
refactoring autonomously as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
