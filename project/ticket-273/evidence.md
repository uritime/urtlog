# Ticket 273 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-273--urtlog-storage-benchmark-harness`
- Changed implementation files:
  - `src/urtlog/storage_benchmark.py`
  - `tests/test_storage_benchmark.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_storage_benchmark.py` -> 3 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 784 passed, 1 skipped (base suite 781 passed, 1 skipped; +3 new tests).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, 3 pre-existing warnings.
- 10k event recording run: append p50/p95/p99 1.375/1.916/3.082 ms; query p50/p95/p99 68.55/84.81/86.75 ms; replay p50/p95/p99 738.16/793.34/798.25 ms (all 10000 events); cold start 6.093 ms; reopen 1.287 ms; maxrss 56236 KiB; disk 33089932 bytes; total 17.63 s.
- 100k event recording run: append p50/p95/p99 1.208/1.800/2.773 ms; query p50/p95/p99 492.83/528.17/534.99 ms; replay p50/p95/p99 8661.53/9129.29/9170.86 ms (all 100000 events); cold start 3.940 ms; reopen 1.079 ms; maxrss 60664 KiB; disk 331228063 bytes; total 154.75 s.
