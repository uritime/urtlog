# Ticket 008: Add bounded periodic POA catalog and registry refresh with stale expiry (PLF-29708)

- **ID**: ticket-008
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-21
- **Execution authority**: `SESSION_EXECUTION_AUTHORIZATION` (user directive: `"kontynuuj,scalaj,wykonaj publikacje"` for `uritime/urtlog` `PLF-29708`)

## Goal and scope

Add a standalone, zero-dependency module (`src/urtlog/poa_refresh.py`, runnable as `python -m urtlog.poa_refresh`) and test suite (`tests/test_poa_refresh.py`) implementing bounded periodic refresh of:
1. The verified local OQLLM POA catalog (`http://127.0.0.1:11437/v1/poa/catalog` -> `UnifiedRegistry.refresh_poa_catalog()`), refreshing before the 300s snapshot TTL expires, losing advisory visibility when expired or unavailable, and recovering cleanly when the publisher returns.
2. Configured loopback POA registry discovery sources (defaulting to `http://127.0.0.1:11437/v1/poa/registry` and `http://127.0.0.1:8780/v1/poa/registry`), syncing operations with bounded TTL (`expires_at`), immediately expiring entries removed by their source, expiring stale entries whose TTL elapsed during source outages, and recovering on subsequent sync without ever writing unverified discovery rows into `poa_current`.

Host systemd timer installation remains explicitly gated on human operator approval per `PLF-29708`.

## Acceptance criteria

- [x] AC-01: `PoaRefreshConfig` and `validate_loopback_poa_url` enforce fail-closed validation (loopback HTTP only, no credentials/fragments, finite bounds, `interval_seconds <= 240s` when refreshing the 300s verified catalog, symlink refusal).
- [x] AC-02: Verified catalog refresh renews `poa_current` before TTL expiry, reports outages without corrupting state, loses `decision_candidates()` visibility upon expiry, and recovers when the publisher returns.
- [x] AC-03: Multi-source discovery sync covers both `:11437` and `:8780` with per-source fault isolation, immediate expiry of removed operations, TTL expiry during outages, recovery on reconnect, and zero writes to `poa_current`.
- [x] AC-04: Full `pytest` (with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`), `.governance/standard_pack_check.py`, `./project/governance-check.sh --base origin/main`, and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
