# Ticket 018: Add layer-agnostic instrumentation adapters for HTTP, CLI and function or class calls

- **ID**: ticket-018
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Requested by the owner in the session: run the urtlog tests and check whether the
`LOG` 4-tuple (time, input, output, status) can be reused at other application layers —
API requests (URL, request, response, status), CLI/shell command invocations and
function/class calls — and reuse it across Heyasa-family projects.

Scope of this ticket (code only; the analysis report is a separate `integration` ticket):

- `src/urtlog/instrument.py`: one call model (`UrtRecorder`, `CallScope`) with adapters
  for functions/classes (`traced`, `trace_methods`, sync+async), stdlib HTTP servers
  (`instrument_http_handler`), WSGI (`UrtWsgiMiddleware`), HTTP client (`http_request`),
  CLI (`run_command`, `python -m urtlog.instrument exec -- CMD`) and file sinks
  (`jsonl_sink`, `dsl_sink`) for non-Python producers. Digest-only by default.
- `src/urtlog/bridge_kernel.py`: single owner of the helpers duplicated in the
  heyasa/willcore/willgui/willmux `urtlog_bridge.py` copies.

## Acceptance criteria

- [x] AC-01: Each layer emits exactly one `uritime.urtlog.record/v2` record per call with URT interval, sanitized URI, `ni:///sha-256` URN_IN/URN_OUT digests and a mapped STATUS (HTTP <400 / exit 0 / no exception = `succeeded`).
- [x] AC-02: Query strings, userinfo, headers, exception messages and argv beyond a strict subcommand token never appear in records; payloads reach `UrnVault` only with explicit `capture_payloads=True`.
- [x] AC-03: Nested calls share `parent_run_id` via `ContextVar`; sink failures never propagate to the host; `from_env` is fail-closed when `URTLOG_STATE_DIR` is unset.
- [x] AC-04: DSL lines from `dsl_sink`/`exec` round-trip through `parse_dsl_line` into `UrtLogStore` (language-neutral path for bash/JS/Rust/C producers).
- [x] AC-05: Full `pytest -q` (73 passed), `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
