# Ticket 277 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-277--urtlog-architecture-and-module-ownership-guide`
- Changed implementation files:
  - `docs/ARCHITECTURE.md`
- Regression/verification: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 781 passed, 1 skipped (docs-only change).
- Coverage: URTLog module ownership by layer (record DSL, parser/registry, store/journal, security, runtime, executor, interfaces, observability, extensions), dependency direction/facade rules and append-only/backup/retencja/schema invariants.
