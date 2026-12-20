"""Regression test for additive URTLog hardening package exports."""
from __future__ import annotations

import urtlog


NEW_EXPORTS = (
    "ContextLimitError",
    "ContextLimits",
    "build_agent_context",
    "estimate_tokens",
    "BackupError",
    "create_store_backup",
    "restore_store_backup",
    "verify_store_backup",
    "JsonlStreamError",
    "stream_export_jsonl",
    "stream_import_jsonl",
    "export_trace_span",
    "export_trace_spans",
    "trace_span_for_record",
    "ProjectionCheckpoint",
    "ProjectionEngine",
    "ProjectionError",
    "ProjectionSpec",
    "run_projection",
    "run_storage_benchmark",
    "MigrationStep",
    "SchemaUpcastChain",
    "UpcastError",
    "default_record_chain",
    "extract_schema",
)

PREEXISTING_EXPORTS = (
    "UrtLogStore",
    "UriBus",
    "parse_dsl_line",
    "UrtEventRecord",
    "audit_causality",
    "replay_bitemporal",
    "make_correction",
)


def test_additive_hardening_exports_are_available():
    missing = [name for name in NEW_EXPORTS if not hasattr(urtlog, name)]
    assert missing == []
    assert set(NEW_EXPORTS) <= set(urtlog.__all__)
    assert all(hasattr(urtlog, module) for module in ("projections", "agent_context", "otel", "jsonl_stream", "upcast", "storage_benchmark", "backup"))


def test_existing_public_exports_remain_available():
    for name in PREEXISTING_EXPORTS:
        assert hasattr(urtlog, name)
    assert len(urtlog.__all__) == len(set(urtlog.__all__))
