# Ticket 271 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-271--urtlog-opentelemetry-mapping-and-streaming-jsonl-quarantine`
- Changed implementation files:
  - `src/urtlog/otel.py`
  - `src/urtlog/jsonl_stream.py`
  - `tests/test_otel.py`
  - `tests/test_jsonl_stream.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_otel.py tests/test_jsonl_stream.py` -> 7 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 788 passed, 1 skipped (base suite 781 passed, 1 skipped; +7 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- Microbenchmark: 500 span mappings 5.613 ms; JSONL export 500 records 3.413 ms; JSONL import 500 records 2.648 ms.
