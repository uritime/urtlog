# Ticket 270 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-270--urtlog-projections-and-bounded-agent-context`
- Changed implementation files:
  - `src/urtlog/projections.py`
  - `src/urtlog/agent_context.py`
  - `tests/test_projections.py`
  - `tests/test_agent_context.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_projections.py tests/test_agent_context.py` -> 6 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 787 passed, 1 skipped (base suite 781 passed, 1 skipped; +6 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- Microbenchmark: 500-event projection rebuild 1.220 ms; 500-record bounded context 7.638 ms (50 items, 3230 estimated tokens).
