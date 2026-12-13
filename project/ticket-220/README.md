# Ticket 220: Audit UriBus 12h/3d storage, ticket-state and URN/URL standard

- **ID**: ticket-220
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Deliver an empirical architectural audit (`docs/analysis/uribus-storage-ticket-state-standard-audit-2026-12-13.md`)
covering `wellmanifest/uribus`, `wellmanifest/logs` (`uribus-autonomy-profile/v1`),
and live `uritime/urtlog` storage (`12 h` hot window, `3-day` archive,
cross-application state sharing across `personauth` + `heyasa` + `willman` +
`koru` + `planfile`, and dual `URN` + `URL` addressing for `project/*/*`).

## Acceptance criteria

- [x] AC-01: Audit report written at `docs/analysis/uribus-storage-ticket-state-standard-audit-2026-12-13.md` and linked in `docs/README.md`.
- [x] AC-02: `./project/governance-check.sh` and `wellmanifest/docs` `check.py` structural checks pass for the new deliverable.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
