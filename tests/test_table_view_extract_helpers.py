"""Unit tests for decomposed extract_table_row column formatting helpers."""

from __future__ import annotations

from urtlog.table_view import (
    _dict_field,
    _extract_row_header,
    _format_actor_address,
    _format_row_summary,
    _format_uri_columns,
    _format_urt_address,
    _format_urt_value,
    extract_table_row,
)


def test_dict_field_header_urt_and_uri_helpers() -> None:
    assert _dict_field({"urt": {"at": "x"}}, "urt") == {"at": "x"}
    assert _dict_field({"urt": "bad"}, "urt") == {}

    assert _extract_row_header({"kind": "intent", "status": "planned", "stage": "commissioned", "event_id": "e1", "source": "cli"}) == (
        "PLAN",
        "planned",
        "commissioned",
        "e1",
        "cli",
    )
    assert _extract_row_header({"kind": "custom"})[0] == "CUSTOM"

    urt = {
        "urt_uri": "urt://2026-01-01T00:00:00Z",
        "time_path": "t/2026/01/01/00/00/00.123456",
        "at": "2026-01-01T00:00:00Z",
    }
    assert _format_urt_address(urt, urt_width=40) == "urt://2026-01-01T00:00:00Z"
    assert _format_urt_address(urt, urt_width=22) == "t/2026/01/01/00/00/00"
    assert _format_urt_address({"at": "2026-01-01T00:00:00Z"}, urt_width=22) == "2026-01-01T00:00:00Z"
    assert _format_urt_address({}, urt_width=22) == "-"

    assert _format_urt_value({"step_seconds": 30}, kind_label="LOG", status="succeeded", stage="completed") == "LOG succeeded completed PT30S"
    assert _format_urt_value({"kind": "interval", "start": "s1", "end": "e1"}, kind_label="LOG", status="ok", stage="done") == "LOG ok done s1..e1"
    assert _format_urt_value({}, kind_label="LOG", status="ok", stage="done") == "LOG ok done"

    addr, val = _format_uri_columns({"raw": "proc://ops/run", "params": {"b": "2", "a": "1", "c": "3"}}, source="s", seq=5, event_id="e1")
    assert addr == "proc://ops/run"
    assert val == "s #5 e1 a=1 b=2"
    assert _format_uri_columns({}, source="", seq=None, event_id="") == ("-", "-")


def test_actor_summary_and_extract_table_row_end_to_end() -> None:
    assert _format_actor_address({"custody": {"executed_by": "system"}, "call_path": "/r1/completed", "repository": "uritime/urtlog"}) == (
        "/r1/completed @uritime/urtlog"
    )
    assert _format_actor_address({"actor": "alice"}) == "alice"

    assert _format_row_summary({"summary": "hello", "metadata": {"k": "v"}}) == "hello"
    assert _format_row_summary({"metadata": {"k": "v"}, "dsl": "LOG ..."}) == "k=v"
    assert _format_row_summary({"dsl": "LOG ..."}) == "LOG ..."
    assert _format_row_summary({}) == "-"

    row = extract_table_row(
        {
            "event_id": "evt-9",
            "kind": "contract",
            "status": "active",
            "stage": "ratified",
            "source": "dsl",
            "urt": {"time_path": "t/2026/01/01/00/00/00.000000", "step_seconds": 10},
            "uri": {"raw": "proc://ops/sign", "params": {"env": "prod"}},
            "custody": {"executed_by": "agent-1"},
            "repository": "uritime/urtlog",
            "summary": "Signed",
        },
        seq=7,
    )
    assert row["kind"] == "CONTRACT"
    assert row["addresses"]["actor"] == "agent-1 @uritime/urtlog"
    assert row["values"]["urt"] == "CONTRACT active ratified PT10S"
    assert row["values"]["uri"] == "dsl #7 evt-9 env=prod"
    assert row["values"]["value"] == "Signed"
