import json

import pytest

from urtlog.cli import main
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore


def cycle(*probes):
    return {"schema": "subactor.autonom-cycle/v1", "host": "worker/linux",
            "observed_at": "2026-11-25T08:43:05+00:00", "program": "/private/program",
            "results": list(probes), "drift": [], "proposals": []}


def test_native_cycle_replay_and_heyasa_visibility(tmp_path, capsys):
    path = tmp_path / "last-cycle.json"
    snapshot = cycle({"id": "queue", "ok": False, "error": None,
                      "violations": [{"fact": "missing", "actual": "private-value"}]},
                     {"id": "reader", "ok": False, "error": "private-error", "violations": []},
                     {"id": "normal", "ok": True, "violations": []})
    path.write_text(json.dumps(snapshot))
    state = tmp_path / "journal"
    args = ["--state", str(state), "--principal", "monag", "ingest", "--source", "autonom", "--file", str(path)]
    for expected in (3, 0):
        assert main(args) == 0
        assert json.loads(capsys.readouterr().out)["inserted"] == expected
    with UrtLogStore(state) as store:
        ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}),
                            max_sensitivity="internal")
        rows = store.query(ctx, source="autonom", repository="subactor/autonom")
    parent, = [r for r in rows if r["causation_id"] is None]
    assert parent["status"] == "failed" and parent["metadata"]["healthy"] == 1
    children = {r["metadata"]["probe"]: r for r in rows if r["causation_id"] == parent["event_id"]}
    assert children["queue"]["status"] == "failed"
    assert children["reader"]["status"] == "unknown"
    assert all(r["run_id"] == parent["event_id"] and r["owner_principal"] == "monag" for r in rows)
    assert "private" not in (state / "events.jsonl").read_text()


def test_no_data_unreadable_and_invalid_cycle():
    from urtlog.autonom import adapt_autonom_cycle

    healthy = cycle({"id": "q", "ok": True, "violations": []})
    only, = adapt_autonom_cycle(healthy)
    assert only.status == "succeeded"
    assert adapt_autonom_cycle(cycle())[0].status == "unknown"
    unreadable = cycle({"id": "q", "ok": False, "error": "timeout", "violations": []})
    assert [r.status for r in adapt_autonom_cycle(unreadable)] == ["unknown", "unknown"]
    assert only.event_id != adapt_autonom_cycle(unreadable)[0].event_id
    for broken in (dict(healthy, schema="other/v1"), dict(healthy, observed_at=None),
                   dict(healthy, results=None), cycle({"id": "q", "ok": "true"})):
        with pytest.raises(ValueError):
            adapt_autonom_cycle(broken)
