"""LOG-015 bounded deterministic agent context query tests."""
from __future__ import annotations

import copy

import pytest

from urtlog.agent_context import (
    ContextLimitError,
    ContextLimits,
    build_agent_context,
    estimate_tokens,
)


def _records():
    return [
        {
            "event_id": "e1",
            "seq": 1,
            "kind": "log",
            "uri": {"raw": "proc://svc/jobs/run", "op_path": "op/proc/svc/jobs/run"},
            "urt": {
                "at_us": 1000,
                "at": "1970-01-01T00:00:01Z",
                "urt_uri": "urt:v1:instant:1970-01-01T00:00:01Z",
                "time_path": "t/1970/01/01/00/00/01.000000",
            },
            "inputs": [{"urn": "urn:test:a", "res_path": "res/test/a"}],
            "outputs": [{"urn": "urn:test:out", "res_path": "res/test/out"}],
            "metadata": {"correlation_id": "corr-1"},
            "recorded_at_us": 2000,
        },
        {
            "event_id": "e2",
            "seq": 2,
            "kind": "log",
            "uri": {"raw": "proc://svc/jobs/other", "op_path": "op/proc/svc/jobs/other"},
            "urt": {
                "at_us": 1500,
                "at": "1970-01-01T00:00:01.5Z",
                "urt_uri": "urt:v1:instant:1970-01-01T00:00:01.5Z",
                "time_path": "t/1970/01/01/00/00/01.500000",
            },
            "inputs": [{"urn": "urn:test:b", "res_path": "res/test/b"}],
            "outputs": [],
            "causation_id": "e1",
            "metadata": {"correlation_id": "corr-2"},
            "recorded_at_us": 2100,
        },
    ]


def test_queries_by_urn_uri_urt_and_correlation():
    records = _records()
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, urn="urn:test:a")["items"]] == ["e1"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, urn="urn:test:*")["items"]] == ["e1", "e2"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, urn="res/test")["items"]] == ["e1", "e2"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, uri="proc://svc/*")["items"]] == ["e1", "e2"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, uri="op/proc/svc/jobs/run")["items"]] == ["e1"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, urt="t/1970/01/01/00/00/01.5")["items"]] == ["e2"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, urt="urt:v1:instant:1970-01-01T00:00:01Z")["items"]] == ["e1"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, correlation="corr-1")["items"]] == ["e1"]
    assert [item["provenance"]["event_id"] for item in build_agent_context(records, correlation="e1")["items"]] == ["e2"]
    both = build_agent_context(records, correlation="corr-1", uri="proc://svc/jobs/run")
    assert both["total_matches"] == 1
    assert both["items"][0]["provenance"]["matched"] == ["uri", "correlation"]


def test_limits_provenance_and_no_input_mutation():
    records = _records()
    snapshot = copy.deepcopy(records)
    result = build_agent_context(records, correlation="corr-1")
    assert records == snapshot
    assert result["schema"] == "uritime.urtlog.agent-context/v1"
    assert result["included_count"] == 1
    assert result["estimated_tokens"] <= result["limits"]["max_tokens"]
    assert result["provenance"]["no_llm"] is True
    assert result["items"][0]["provenance"]["event_time_us"] == 1000
    assert result["items"][0]["provenance"]["knowledge_time_us"] == 2000
    result["items"][0]["record"]["event_id"] = "mutated"
    assert records[0]["event_id"] == "e1"
    assert estimate_tokens({"a": 1}) >= 1

    bounded = build_agent_context(records, limits=ContextLimits(max_records=1, max_tokens=10000))
    assert bounded["included_count"] == 1
    assert bounded["omitted_count"] == 1
    assert bounded["truncated"] is True

    tiny = build_agent_context(records, token_counter=lambda _item: 10, limits=ContextLimits(max_records=10, max_tokens=15))
    assert tiny["included_count"] == 1
    assert tiny["estimated_tokens"] == 10
    assert tiny["truncated"] is True

    none = build_agent_context(records, token_counter=lambda _item: 100, limits=ContextLimits(max_records=10, max_tokens=1))
    assert none["items"] == []
    assert none["omitted_count"] == 2


def test_query_and_limit_validation():
    with pytest.raises(ContextLimitError):
        ContextLimits(max_records=0)
    with pytest.raises(ContextLimitError):
        ContextLimits(max_tokens=0)
    with pytest.raises(ContextLimitError):
        ContextLimits(max_records=1001)
    with pytest.raises(ContextLimitError):
        build_agent_context([], urn="")
    with pytest.raises(ContextLimitError):
        build_agent_context([], token_counter=42)
    with pytest.raises(ContextLimitError):
        build_agent_context(_records(), token_counter=lambda _item: -1, limits=ContextLimits(max_tokens=10))
