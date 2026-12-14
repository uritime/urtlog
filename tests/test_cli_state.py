import json
from unittest.mock import Mock

import pytest

from urtlog import cli


def test_cli_reads_same_configured_journal_across_working_directories(tmp_path, monkeypatch, capsys):
    state = tmp_path / "shared journal"
    monkeypatch.setenv("URTLOG_STATE_DIR", str(state))
    monkeypatch.chdir(tmp_path)
    line = ("LOG URT(at=2026-11-24T07:00:00Z) URI(check://reflex/ci/status) "
            "URN_IN(urn:uritime:check:source) URN_OUT(urn:uritime:check:result) STATUS(succeeded)")
    assert cli.main(["append-dsl", line]) == 0
    event_id = json.loads(capsys.readouterr().out)["event_id"]
    reader = tmp_path / "reader"
    reader.mkdir()
    monkeypatch.chdir(reader)
    assert cli.main(["query"]) == 0
    assert [row["event_id"] for row in json.loads(capsys.readouterr().out)] == [event_id]
    assert not (reader / ".urtlog").exists()
    assert not (tmp_path / ".urtlog").exists()
    assert cli.main(["--state", str(tmp_path / "explicit"), "query"]) == 0
    assert json.loads(capsys.readouterr().out) == []


@pytest.mark.parametrize("value", [None, "", "  "])
def test_cli_falls_back_to_local_directory(tmp_path, monkeypatch, value):
    monkeypatch.chdir(tmp_path)
    if value is None:
        monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)
    else:
        monkeypatch.setenv("URTLOG_STATE_DIR", value)
    assert cli.main(["query"]) == 0
    assert (tmp_path / ".urtlog" / "urilog.sqlite3").is_file()


def test_service_entry_points_use_configured_state(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "service"
    monkeypatch.setenv("URTLOG_STATE_DIR", str(state))
    opened = []
    contexts = []

    def rest(facade, **kwargs):
        opened.append(facade.store.state_dir)
        contexts.append(("rest", kwargs["default_ctx"]))
        return Mock()

    def mcp_serve(server):
        opened.append(server.facade.store.state_dir)
        contexts.append(("mcp", server.ctx))

    monkeypatch.setattr(cli, "build_rest_server", rest)
    monkeypatch.setattr(cli.UrtMcpServer, "serve_stdio", mcp_serve)
    assert cli.main_rest() == cli.main_mcp() == 0
    assert opened == [state, state]
    assert not (tmp_path / ".urtlog").exists()
    for _kind, ctx in contexts:
        assert ctx.principal == "heyasa"
        assert ctx.roles == frozenset({"assistant"})
        assert ctx.groups == frozenset({"ops"})


def test_serve_rest_preserves_explicit_role_without_default_ops(tmp_path, monkeypatch):
    state = tmp_path / "service-explicit"
    monkeypatch.setenv("URTLOG_STATE_DIR", str(state))
    captured = []
    monkeypatch.setattr(cli, "build_rest_server", lambda _f, **kw: captured.append(kw["default_ctx"]) or Mock())
    assert cli.main(["--role", "auditor", "serve-rest"]) == 0
    assert len(captured) == 1
    assert captured[0].roles == frozenset({"auditor"})
    assert captured[0].groups == frozenset()


def test_query_help_documents_fts_and_prefix_semantics(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["query", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "FTS5 boolean expressions" in help_text
    assert "Hyphenated identifiers" in help_text
    assert "quoted literal phrase" in help_text
    assert "--text proc://uribus/fleet" in help_text
    assert "--op-prefix op/proc/uribus/" in help_text
    assert "O(log N)" in help_text

    state = tmp_path / "query-help-examples"
    monkeypatch.setenv("URTLOG_STATE_DIR", str(state))
    line = (
        "LOG URT(at=2026-12-13T10:00:00Z) URI(proc://uribus/fleet) "
        "URN_IN(urn:uritime:fleet:in) URN_OUT(urn:uritime:fleet:out) STATUS(succeeded)"
    )
    assert cli.main(["append-dsl", line]) == 0
    event_id = json.loads(capsys.readouterr().out)["event_id"]

    assert cli.main(["query", "--text", "proc://uribus/fleet"]) == 0
    assert [row["event_id"] for row in json.loads(capsys.readouterr().out)] == [event_id]

    assert cli.main(["query", "--op-prefix", "op/proc/uribus/"]) == 0
    assert [row["event_id"] for row in json.loads(capsys.readouterr().out)] == [event_id]
