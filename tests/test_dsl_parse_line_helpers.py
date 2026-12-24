"""Unit tests for decomposed parse_dsl_line clause and metadata helpers."""

from __future__ import annotations

import pytest

from urtlog.dsl import (
    OperationUri,
    UrtTime,
    _build_dsl_custody,
    _build_dsl_metadata,
    _derive_dsl_event_id,
    _parse_dsl_contract_metadata,
    _parse_dsl_header_and_blocks,
    _parse_dsl_urt_block,
    _parse_dsl_urt_range,
    _parse_optional_dsl_kv,
    _resolve_dsl_repository,
    _resolve_dsl_summary,
    parse_dsl_line,
)


def test_parse_dsl_header_and_blocks_and_optional_kv() -> None:
    kind, default_status, proactive, blocks = _parse_dsl_header_and_blocks(
        "LOG URT(at=2026-01-01T00:00:00Z) URI(proc://ops/run) URN_IN(none) URN_OUT(none)"
    )
    assert (kind, default_status, proactive) == ("log", "succeeded", False)
    assert set(blocks) == {"URT", "URI", "URN_IN", "URN_OUT"}
    assert _parse_optional_dsl_kv({"META": "repo=r,env=prod"}, "META") == {"repo": "r", "env": "prod"}
    assert _parse_optional_dsl_kv({}, "META") == {}

    trig_kind, trig_status, trig_proactive, _ = _parse_dsl_header_and_blocks("TRIGGER URI(proc://ops/watch)")
    assert (trig_kind, trig_status, trig_proactive) == ("trigger", "armed", True)

    with pytest.raises(ValueError, match="empty DSL line"):
        _parse_dsl_header_and_blocks("   ")
    with pytest.raises(ValueError, match="DSL statement must start"):
        _parse_dsl_header_and_blocks("LOG")
    with pytest.raises(ValueError, match="DSL statement must start"):
        _parse_dsl_header_and_blocks("INTENT URI(proc://ops/x)")
    with pytest.raises(ValueError, match="missing required DSL clause"):
        _parse_dsl_header_and_blocks("LOG URT(at=2026-01-01T00:00:00Z) URI(proc://ops/run)")


def test_parse_dsl_urt_range_and_block() -> None:
    assert _parse_dsl_urt_range({}) == (None, None)
    assert _parse_dsl_urt_range({"range": "none"}) == (None, None)
    start_us, end_us = _parse_dsl_urt_range({"range": "2026-01-01T00:00:00Z/2026-01-01T00:01:00Z"})
    assert start_us is not None and end_us is not None and end_us - start_us == 60_000_000

    with pytest.raises(ValueError, match="start/end"):
        _parse_dsl_urt_range({"range": "bad"})
    with pytest.raises(ValueError, match="start <= end"):
        _parse_dsl_urt_range({"range": "2026-01-01T00:01:00Z/2026-01-01T00:00:00Z"})

    proactive_default = _parse_dsl_urt_block({}, kind="trigger", proactive=True)
    assert proactive_default.anchor == "reactive"
    proactive_token = _parse_dsl_urt_block({"URT": "at=now"}, kind="sensor", proactive=True)
    assert proactive_token.anchor == "now"
    proactive_missing_at = _parse_dsl_urt_block({"URT": "tz=UTC"}, kind="template", proactive=True)
    assert proactive_missing_at.anchor == "template"

    with pytest.raises(ValueError, match="requires at="):
        _parse_dsl_urt_block({"URT": "tz=UTC"}, kind="log", proactive=False)


def test_contract_custody_event_id_repo_summary_and_end_to_end() -> None:
    digest = "sha256:" + "a" * 64
    with pytest.raises(ValueError, match="require a CONTRACT"):
        _parse_dsl_contract_metadata("contract", {})
    with pytest.raises(ValueError, match="only valid on CONTRACT"):
        _parse_dsl_contract_metadata("log", {"CONTRACT": "id=c1"})

    c_meta = _parse_dsl_contract_metadata(
        "contract",
        {"CONTRACT": f"id=c-1,digest={digest},parties=owner:alice|agent:bob"},
    )
    assert c_meta is not None and c_meta["id"] == "c-1"
    assert _resolve_dsl_summary({}, c_meta) == "CONTRACT c-1"
    assert _resolve_dsl_summary({"summary": "custom"}, c_meta) == "custom"
    assert _resolve_dsl_summary({}, None) == ""

    meta_out = _build_dsl_metadata({"id": "e1", "source": "s", "custom": "v"}, c_meta)
    assert meta_out == {"custom": "v", "contract": c_meta}

    op_uri = OperationUri.parse("proc://ops/run?repository=uritime/urtlog")
    assert _resolve_dsl_repository({"repo": "override/repo"}, op_uri) == "override/repo"
    assert _resolve_dsl_repository({}, op_uri) == "uritime/urtlog"

    custody = _build_dsl_custody(
        {"delegation": "alice>bob", "recipients": "r1|r2"},
        eff_actor="exec",
        eff_owner="alice",
        commissioned_by=None,
        recipients=("fallback",),
    )
    assert custody.delegation_chain == ("alice", "bob")
    assert custody.recipients == ("r1", "r2")
    assert custody.commissioned_by == "alice"

    urt = UrtTime(at_us=1_700_000_000_000_000)
    assert _derive_dsl_event_id(
        {"id": "evt-fixed"},
        kind="log",
        eff_source="dsl",
        urt=urt,
        op_uri=op_uri,
        inputs=(),
        outputs=(),
        status="succeeded",
        stage_kv={},
    ) == "evt-fixed"
    derived_id = _derive_dsl_event_id(
        {},
        kind="log",
        eff_source="dsl",
        urt=urt,
        op_uri=op_uri,
        inputs=(),
        outputs=(),
        status="succeeded",
        stage_kv={},
    )
    assert derived_id.startswith("evt-") and len(derived_id) == 20

    rec_log = parse_dsl_line(
        "LOG URT(at=2026-01-01T00:00:00Z) URI(proc://ops/run?repo=uritime/urtlog) URN_IN(none) URN_OUT(none)"
    )
    assert (rec_log.kind, rec_log.repository, rec_log.status) == ("log", "uritime/urtlog", "succeeded")

    rec_trig = parse_dsl_line("TRIGGER URI(proc://ops/watch)")
    assert (rec_trig.kind, rec_trig.status, rec_trig.urt.anchor) == ("trigger", "armed", "reactive")

    rec_contract = parse_dsl_line(
        f"CONTRACT URT(at=2026-01-01T00:00:00Z) URI(proc://ops/sign) URN_IN(none) URN_OUT(none) CONTRACT(id=c-1,digest={digest},parties=owner:alice|agent:bob)"
    )
    assert rec_contract.summary == "CONTRACT c-1"
    assert rec_contract.metadata["contract"]["id"] == "c-1"
