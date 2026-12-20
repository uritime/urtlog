# Ticket 279 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-279--urtlog-shared-golden-contract-validation`
- Changed implementation files:
  - `models/test_shared_golden_contract.py`
- Shared fixture discovery: `URTIME_GOLDEN_CONTRACT` override, sibling `urt/models/golden-contract-v1.json`, or sibling `urt/.worktrees/*/models/golden-contract-v1.json`; skips when unavailable.
- Validates URTLog `DSL_KIND_PREFIXES`, exact log/intent status sets, status membership in `VALID_STATUSES`, error code uniqueness/format, `SCHEMA`, and lossless `parse_dsl_line`/`to_dsl` roundtrip including URI/URT timestamps.
- Regression test: `PYTHONPATH=src .venv/bin/python -m pytest -q models/test_shared_golden_contract.py` -> 2 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 781 passed, 1 skipped.
- Governance: `./project/governance-check.sh --base 78cdc0f539247518099b378fa3b28cf1fc11c328` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- No commit/push/publish was performed; changes remain in the governed worktree.
