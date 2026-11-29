# Ticket 089: Seed a genuine pre-upgrade URI Bus receipt fixture

- **ID**: ticket-089
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Build the migration fixture from its historical PLAN and LOG records. This keeps it valid after the public dispatch API begins requiring durable reservations.

SESSION_EXECUTION_AUTHORIZATION: The user requested testing and deployment of durable URI Bus dispatch.

## Acceptance criteria

- [x] AC-01: An exact SQLite fixture without the reservation table and index replays an old receipt after migration and after 501 newer events.
