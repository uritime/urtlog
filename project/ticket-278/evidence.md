# Ticket 278 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-278--urtlog-verification-and-benchmark-evidence-summary`
- Changed implementation files:
  - `docs/VERIFICATION.md`
- Regression/verification: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 781 passed, 1 skipped (docs-only change).
- Coverage: baseline SHA, test counts, 10k/100k storage benchmark table, new-module microbenchmarks, failure smoke, ticket map and residual work.
