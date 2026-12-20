# Ticket 276 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-276--urtlog-python-compatibility-ci-matrix`
- Changed implementation files:
  - `.github/workflows/urtlog-compatibility.yml`
- Verification: YAML parses via PyYAML; `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 781 passed, 1 skipped (workflow-only change).
- Coverage: Python 3.11/3.12/3.13 matrix, pinned checkout/setup-python SHAs, read-only permissions, push/PR to main, no publish or secret usage.
