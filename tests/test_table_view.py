from __future__ import annotations

from dataclasses import replace
import io
import json
import re
import threading
import time

import pytest

from urtlog import table_view
from urtlog.dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_dsl_line, parse_utc_us
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _sample_record(
    event_id: str,
    *,
    kind: str = "log",
    status: str = "succeeded",
    stage: str = "completed",
    source: str = "twinpilot",
    summary: str = "Pipeline completed cleanly",
    in_urn: str = "urn:uritime:input:alpha-resource-with-very-long-identifier-" + ("x" * 90),
    out_urn: str = "urn:uritime:output:beta-resource-with-very-long-identifier-" + ("y" * 90),
    sensitivity: str = "internal",
    owner: str = "heyasa",
    repository: str = "paxlet-com/heyasa",
) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind=kind,
        source=source,
        urt=UrtTime(at_us=parse_utc_us("2026-11-29T18:10:05Z")),
        uri=OperationUri.parse("proc://twinpilot/agent/run?mode=fast"),
        inputs=(
            DataRef(
                urn=in_urn,
                role="input",
                digest="ni:///sha-256;abcdef0123456789deadbeef",
                sensitivity=sensitivity,
            ),
        ),
        outputs=(
            DataRef(
                urn=out_urn,
                role="output",
                digest="ni:///sha-256;9876543210fedcbacafe1234",
                sensitivity=sensitivity,
                planned=(kind == "intent"),
                size_bytes=4096,
            ),
        ),
        status=status,
        stage=stage,
        repository=repository,
        actor="agent:antigravity",
        sensitivity=sensitivity,
        owner_principal=owner,
        summary=summary,
        custody=Custody(
            commissioned_by=owner,
            executed_by="agent:antigravity",
            recipients=(owner,),
        ),
    )


def test_two_line_layout_addresses_first_values_second(tmp_path):
    ctx = AccessContext(principal="heyasa", max_sensitivity="secret")
    with UrtLogStore(tmp_path / "state") as store:
        store.append(_sample_record("evt-log-1", summary="Run finished ok with Polish zażółć gęślą jaźń"))
        store.append(
            _sample_record(
                "evt-plan-2",
                kind="intent",
                status="planned",
                stage="commissioned",
                source="heyasa",
                summary="Planned cleanup step",
            )
        )
        items, high_water = table_view.fetch_table_events(store, ctx, limit=10)

    assert high_water >= 2
    rendered = table_view.render_event_table(items, width=120, ascii_mode=False, use_color=False)
    lines = rendered.splitlines()

    assert lines[0].startswith("T │ URT")
    addr_lines = [line for line in lines if line.startswith("A │ ")]
    val_lines = [line for line in lines if line.startswith("V │ ")]
    assert len(addr_lines) == 2
    assert len(val_lines) == 2

    # Line 1 contains URTLog addresses (time_path, URI, URN_IN, URN_OUT, actor/repo)
    assert "t/2026/11/29/18/10/05" in addr_lines[0]
    assert "proc://twinpilot/" in addr_lines[0]
    assert "urn:uritime:input" in addr_lines[0]
    assert "urn:uritime:outpu" in addr_lines[0]
    assert "agent:antigravity" in addr_lines[0]

    # Line 2 contains URTLog values (KIND status stage, source #seq event_id, role+digest, summary)
    assert "LOG succeeded" in val_lines[0]
    assert "twinpilot" in val_lines[0]
    assert "input sha256:" in val_lines[0]
    assert "output sha256:" in val_lines[0]
    assert "Run finished ok" in val_lines[0]

    assert "PLAN planned" in val_lines[1]
    assert "Planned cleanup step" in val_lines[1]


@pytest.mark.parametrize("width", [60, 80, 100, 120, 160])
@pytest.mark.parametrize("ascii_mode", [False, True])
def test_strict_column_width_and_sanitization(tmp_path, width, ascii_mode):
    ctx = AccessContext(principal="heyasa", max_sensitivity="internal")
    nasty_summary = "\x1b[31mATTACK\x1b[0m\nline2\t\r" + ("ZażółćGęśląJaźń " * 20)
    with UrtLogStore(tmp_path / f"s-{width}-{ascii_mode}") as store:
        store.append(_sample_record("evt-nasty", summary=nasty_summary))
        items, _ = table_view.fetch_table_events(store, ctx, limit=5)

    for use_color in (False, True):
        rendered = table_view.render_event_table(items, width=width, ascii_mode=ascii_mode, use_color=use_color)
        lines = rendered.splitlines()
        assert len(lines) == 5  # header + rule + A + V + row rule
        for line in lines:
            visible = _strip_ansi(line)
            assert len(visible) == width
            assert "ATTACK" not in visible or "\x1b[31m" not in line
            assert "\r" not in visible
            assert "\t" not in visible


def test_real_time_streaming_emits_new_events_without_duplicates(tmp_path):
    state = tmp_path / "stream"
    ctx = AccessContext(principal="heyasa", max_sensitivity="internal")
    with UrtLogStore(state) as writer:
        writer.append(
            replace(
                parse_dsl_line(
                    "LOG URT(at=2026-11-29T18:00:00Z) URI(check://reflex/ci/init) "
                    "URN_IN(urn:uritime:in:0) URN_OUT(urn:uritime:out:0) STATUS(succeeded)",
                    source="reflex",
                ),
                summary="initial event",
            )
        )

    out = io.StringIO()
    stop_event = threading.Event()
    errors: list[BaseException] = []

    def runner() -> None:
        try:
            with UrtLogStore(state) as reader:
                table_view.stream_event_table(
                    reader,
                    ctx,
                    limit=10,
                    follow=True,
                    interval=0.05,
                    width=110,
                    use_color=False,
                    out=out,
                    stop_event=stop_event,
                    max_polls=40,
                )
        except BaseException as exc:  # pragma: no cover - defensive
            errors.append(exc)

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()

    # Wait briefly until initial snapshot rendered, then append 2 new events live
    deadline = time.monotonic() + 3.0
    while "initial event" not in out.getvalue() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert "initial event" in out.getvalue()

    with UrtLogStore(state) as writer:
        writer.append(
            replace(
                parse_dsl_line(
                    "LOG URT(at=2026-11-29T18:00:01Z) URI(check://reflex/ci/step1) "
                    "URN_IN(urn:uritime:in:1) URN_OUT(urn:uritime:out:1) STATUS(started)",
                    source="reflex",
                ),
                summary="live event one",
            )
        )
        writer.append(
            replace(
                parse_dsl_line(
                    "LOG URT(at=2026-11-29T18:00:02Z) URI(check://reflex/ci/step2) "
                    "URN_IN(urn:uritime:in:2) URN_OUT(urn:uritime:out:2) STATUS(succeeded)",
                    source="reflex",
                ),
                summary="live event two",
            )
        )

    deadline = time.monotonic() + 3.0
    while "live event two" not in out.getvalue() and time.monotonic() < deadline:
        time.sleep(0.02)
    stop_event.set()
    thread.join(timeout=2.0)

    assert not errors
    rendered = out.getvalue()
    assert rendered.count("initial event") == 1
    assert rendered.count("live event one") == 1
    assert rendered.count("live event two") == 1
    for line in rendered.splitlines():
        assert len(line) == 110


def test_acl_hides_secret_events_and_filters_work(tmp_path):
    state = tmp_path / "acl"
    with UrtLogStore(state) as store:
        store.append(_sample_record("evt-secret", sensitivity="secret", owner="alice", summary="TOP SECRET DATA"))
        store.append(_sample_record("evt-ok", sensitivity="internal", owner="bob", source="diagit", status="failed", summary="diagit failure"))

    bob = AccessContext(principal="bob", max_sensitivity="internal")
    with UrtLogStore(state) as store:
        items, _ = table_view.fetch_table_events(store, bob, limit=10)
        rendered = table_view.render_event_table(items, width=100, use_color=False)
        assert "TOP SECRET DATA" not in rendered
        assert "diagit failure" in rendered

        filtered, _ = table_view.fetch_table_events(
            store,
            bob,
            filters=table_view.TableFilter(source="diagit", status="failed"),
            limit=10,
        )
        assert [evt["event_id"] for _, evt in filtered] == ["evt-ok"]


def test_table_text_filter_accepts_uri_shaped_text(tmp_path):
    state = tmp_path / "uri_text"
    with UrtLogStore(state) as store:
        store.append(replace(
            _sample_record("evt-fleet", summary="fleet discovery completed"),
            uri=OperationUri.parse("proc://uribus/fleet"),
        ))

    with UrtLogStore(state) as store:
        items, _ = table_view.fetch_table_events(
            store,
            AccessContext(principal="heyasa", max_sensitivity="secret"),
            filters=table_view.TableFilter(text_query="proc://uribus/fleet"),
            limit=10,
        )
    assert [event["event_id"] for _, event in items] == ["evt-fleet"]


def test_standalone_main_once_and_json_modes(tmp_path, capsys):
    state = tmp_path / "cli_state"
    with UrtLogStore(state) as store:
        store.append(_sample_record("evt-1", summary="first"))
        store.append(_sample_record("evt-2", kind="intent", status="planned", stage="commissioned", summary="second"))

    assert table_view.main(["--state", str(state), "--once", "--limit", "5", "--width", "100", "--no-color"]) == 0
    out_text = capsys.readouterr().out
    assert "first" in out_text
    assert "second" in out_text
    for line in out_text.splitlines():
        assert len(line) == 100

    assert table_view.main(["--state", str(state), "--once", "--json", "--kind", "intent"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(rows) == 1
    assert rows[0]["event_id"] == "evt-2"
    assert rows[0]["addresses"]["uri"].startswith("proc://twinpilot/")
    assert rows[0]["values"]["value"] == "second"
