# Ticket 274 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-274--urtlog-shared-cqrs-sink-contract-tests`
- Changed implementation files:
  - `tests/test_sink_contract.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_sink_contract.py` -> 3 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 784 passed, 1 skipped (base suite 781 passed, 1 skipped; +3 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- Contract coverage: shared CQRS sink protocol for PostgresEsSink, ClickHouseHttpSink and NdjsonPartitionSink (schema idempotence, empty batches, event/audit writes, flush) plus Postgres failed-batch rollback.
