# Ticket 275 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-275--urtlog-verified-store-backup-and-restore`
- Changed implementation files:
  - `src/urtlog/backup.py`
  - `tests/test_backup.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_backup.py` -> 4 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 785 passed, 1 skipped (base suite 781 passed, 1 skipped; +4 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- Coverage: manifest SHA-256 verification, dry-run backup/restore, tamper/unsafe path rejection, symlink rejection, non-empty target refusal/forced restore, restored store query and chain verification.
