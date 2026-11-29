from __future__ import annotations

from dataclasses import replace

from urtlog import cli
from urtlog.dsl import parse_dsl_line
from urtlog.store import UrtLogStore


def test_cli_wires_table_and_shell_subcommands(tmp_path, capsys):
    state = tmp_path / "cli_wiring"
    with UrtLogStore(state) as store:
        store.append(
            replace(
                parse_dsl_line(
                    "LOG URT(at=2026-11-29T19:00:00Z) URI(check://heyasa/table/smoke) "
                    "URN_IN(urn:uritime:in:wiring) URN_OUT(urn:uritime:out:wiring) STATUS(succeeded)",
                    source="heyasa",
                ),
                summary="cli wiring test event",
            )
        )

    assert cli.main(["--state", str(state), "table", "--once", "--limit", "5", "--width", "100", "--no-color"]) == 0
    table_out = capsys.readouterr().out
    assert "A │ " in table_out
    assert "V │ " in table_out
    assert "check://heyasa/" in table_out
    assert "cli wiring" in table_out
    for line in table_out.splitlines():
        assert len(line) == 100

    assert cli.main([
        "--state", str(state),
        "shell",
        "--width", "100",
        "--no-color",
        "-c", "status",
        "-c", "tail 5",
    ]) == 0
    shell_out = capsys.readouterr().out
    assert '"events_total": 1' in shell_out
    assert "A │ " in shell_out
    assert "V │ " in shell_out
