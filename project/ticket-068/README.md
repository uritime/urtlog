# Ticket 068: Read OQLLM endpoints and D1 model from the environment

- **ID**: ticket-068
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Eliminate hardcoded OQLLM, Ollama, benchmark gateway URLs and D1 model defaults across `src/urtlog/decision.py`, `src/urtlog/standards.py`, `src/urtlog/benchmark.py`, and `src/urtlog/cli.py` by resolving `URTLOG_D1_MODEL`, `URTLOG_OQLLM_URL`, `URTLOG_OLLAMA_URL`, and `URTLOG_BENCH_GATEWAY_URL` from the environment with backwards-compatible fallbacks and unit test coverage in `tests/test_standards.py`.

## Acceptance criteria

- [x] AC-01: `decision.py`, `standards.py`, `benchmark.py`, and `cli.py` read OQLLM/Ollama endpoints and `D1` model from environment helpers without hardcoded origin/model violations in `nohardcode_check.py`.
- [x] AC-02: `tests/test_standards.py` verifies custom `URTLOG_*` overrides end-to-end and the full `urtlog` test suite passes (`207 passed`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
