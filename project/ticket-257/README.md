# Ticket 257: Compare Gemma and Qwen coding quantizations on RTX 4060 against the installed 4B baseline

- **ID**: ticket-257
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-16

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION under the user request to compare four quantized coding models on the RTX 4060 against the installed Qwen3.5 4B. Publish benchmark evidence only.

## Acceptance criteria

- [x] AC-01: Reuse the five separate Willbench tasks for each model, verify artifact hashes, measure performance, memory and residency, and distinguish quality from speed. Do not change production defaults.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 50 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->

## Verification

The [analysis](../../docs/analysis/rtx4060-code-quantization-2026-12-16.md) and [machine-readable results](../../docs/analysis/rtx4060-code-quantization-2026-12-16.report.json) document five verified weight digests, the original and extended isolated tests, two explicit timeout outcomes and sampled GPU residency. The separate memory-margin trial repeats ten tasks on the same Gemma Q3_K_M digest. Deployment and production policy are unchanged.
