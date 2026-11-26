# Ticket 050: Expose operation evaluation, circuit breaker, and executor scorecard via REST, MCP, and CLI

- **ID**: ticket-050
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-26

## Goal and scope

Expose `urtlog.evaluation` (`record_operation_evaluation`, `evaluate_circuit_breaker`, `executor_scorecard`) across `UrtServiceFacade`, loopback REST endpoints (`/v1/evaluation/record`, `/v1/evaluation/circuit-breaker`, `/v1/evaluation/scorecard`), MCP tools (`urtlog_eval_record`, `urtlog_eval_breaker`, `urtlog_eval_scorecard`), and CLI subcommands (`eval-record`, `eval-breaker`, `eval-scorecard`).

## Acceptance criteria

- [x] AC-01: REST API, MCP server, and CLI expose recording evaluations, querying the circuit breaker, and reading the executor scorecard.
- [x] AC-02: `tests/test_evaluation.py` and existing URTLog server/CLI tests pass alongside `./project/governance-check.sh --actor agent` and `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
