# Ticket 269 evidence

- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Worktree: `.worktrees/ticket-269--urtlog-hardening-causality-bitemporal-replay-and-append-only-corrections`
- Changed implementation files:
  - `src/urtlog/__init__.py`
  - `src/urtlog/causality.py`
  - `src/urtlog/bitemporal.py`
  - `src/urtlog/corrections.py`
  - `tests/test_causality.py`
  - `tests/test_bitemporal.py`
  - `tests/test_corrections.py`
- Regression target: `PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_causality.py tests/test_bitemporal.py tests/test_corrections.py` -> 8 passed.
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 789 passed, 1 skipped (baseline: 781 passed, 1 skipped).
- Governance: `./project/governance-check.sh --base main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- `wellman check --json`: valid true, 0 errors, warnings only (registered requirement, validator scanner, deployment runtime drift).
- Benchmark (median of 3 runs): append avg 1.4068 ms -> 1.2337 ms; query p50 2.9652 ms -> 2.3167 ms; maxrss 34572 KiB -> 34768 KiB.
- Public API: existing exports unchanged; additive exports for causality audit, bitemporal replay and append-only corrections.
