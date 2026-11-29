from __future__ import annotations

from dataclasses import replace
import io
import json

from urtlog import shell
from urtlog.dsl import parse_dsl_line
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore


def test_shell_batch_commands_and_append_flow(tmp_path, capsys):
    state = tmp_path / "shell_state"
    with UrtLogStore(state) as store:
        rec = replace(
            parse_dsl_line(
                "LOG URT(at=2026-11-29T18:30:00Z) URI(check://reflex/ci/unit) "
                "URN_IN(urn:uritime:repo:urtlog) URN_OUT(urn:uritime:report:unit) STATUS(succeeded)",
                source="reflex",
            ),
            summary="initial test pass",
        )
        store.append(rec)

    rc = shell.main([
        "--state", str(state),
        "--width", "100",
        "--ascii",
        "--no-color",
        "-c", "status",
        "-c", "tail 5",
        "-c", f"show {rec.event_id}",
        "-c", "query --status succeeded",
        "-c", "tree",
        "-c", "verify-chain",
        "-c", "brief",
        "-c", "insights",
        "-c", "plan-dag",
        "-c", "custody urn:uritime:report:unit",
        "-c", "lineage urn:uritime:report:unit",
        "-c", "registry --limit 10",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert '"events_total": 1' in out
    assert "initial test pass" in out
    assert rec.event_id in out
    assert "rest_api" in out
    assert "mcp_stdio" in out


def test_shell_set_validation_and_error_recovery(tmp_path):
    state = tmp_path / "shell_err"
    ctx = AccessContext(principal="heyasa", max_sensitivity="internal")
    with UrtLogStore(state) as store:
        out = io.StringIO()
        err = io.StringIO()
        inp = io.StringIO(
            '\n'.join([
                "set width 96",
                "set limit 3",
                "set ascii on",
                "set color off",
                "set principal admin",
                "set clearance secret",
                "unknowncmd",
                'table --once "unclosed',
                "table --no-such-flag",
                "append LOG URT(at=2026-11-29T18:35:00Z) URI(check://heyasa/task/step) URN_IN(urn:a:b:c) URN_OUT(urn:a:b:d) STATUS(succeeded)",
                "tail 1",
                "quit",
            ]) + "\n"
        )
        repl = shell.UrtShell(store, ctx, stdin=inp, stdout=out, stderr=err, no_color=True)
        repl.cmdloop()

    assert repl.ctx.principal == "heyasa"
    assert repl.ctx.max_sensitivity == "internal"
    assert repl.width == 96
    assert repl.limit == 3
    assert repl.ascii_mode is True
    assert repl.no_color is True

    stderr_text = err.getvalue()
    assert "cannot modify immutable AccessContext field 'principal'" in stderr_text
    assert "cannot modify immutable AccessContext field 'clearance'" in stderr_text
    assert "unknown command: unknowncmd" in stderr_text
    assert "No closing quotation" in stderr_text
    assert "unrecognized arguments: --no-such-flag" in stderr_text

    stdout_text = out.getvalue()
    assert "check://heyasa/task/step" in stdout_text
    assert "LOG succeeded" in stdout_text
    # Ensure width=96 was honored by tail
    table_lines = [ln for ln in stdout_text.splitlines() if ln.startswith("T | ") or ln.startswith("A | ") or ln.startswith("V | ")]
    assert table_lines
    for ln in table_lines:
        assert len(ln) == 96


def test_shell_catches_keyboard_interrupt_in_table_and_continues(tmp_path, monkeypatch):
    state = tmp_path / "shell_sigint"
    ctx = AccessContext(principal="heyasa", max_sensitivity="internal")

    def fake_stream(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(shell, "stream_event_table", fake_stream)
    with UrtLogStore(state) as store:
        out = io.StringIO()
        err = io.StringIO()
        inp = io.StringIO("table\nstatus\nquit\n")
        repl = shell.UrtShell(store, ctx, stdin=inp, stdout=out, stderr=err, no_color=True)
        repl.cmdloop()

    output = out.getvalue()
    assert "[table stream stopped]" in output
    assert '"principal": "heyasa"' in output
    assert err.getvalue() == ""
