# Ticket 272 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-272--urtlog-versioned-schema-upcast-chain`
- Changed implementation files:
  - `src/urtlog/upcast.py`
  - `tests/test_upcast.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_upcast.py` -> 3 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 784 passed, 1 skipped (base suite 781 passed, 1 skipped; +3 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- Microbenchmark: 500 historical v1 -> v2 upcasts 18.368 ms.
- Migration safety: explicit one-hop chain, duplicate/ambiguous source rejection, cycle rejection, strict schema return check and non-mutating historical fixture upcast tested.
