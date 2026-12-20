# Ticket 281 evidence

- Base SHA: `3e7b8044d285fabe21b957dda300d59793ff702c`
- Worktree: `.worktrees/ticket-281--export-additive-urtlog-hardening-apis`
- Changed implementation files:
  - `src/urtlog/__init__.py`
  - `tests/test_public_additive_exports.py`
- Targeted regression: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_public_additive_exports.py` -> 2 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 817 passed, 1 skipped.
- Governance: `./project/governance-check.sh --base origin/main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- Added package-level exports for projections, agent context, OTel mapping, JSONL streaming, schema upcast, storage benchmark and backup APIs; existing exports preserved.
- Branch intentionally does not modify `project/TICKETS.md`.
