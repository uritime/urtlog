from concurrent.futures import ThreadPoolExecutor
import json

import pytest

from urtlog.adapters import adapt_reflex_analysis
from urtlog.cli import main
from urtlog.facts import OPTIONS, observe_check, retry_facts
from urtlog.store import UrtLogStore


def sample(i=1, **changes):
    return dict({"event_type": "check.fact", "operation": "ops.snapshot", "repository": "semcod/monag",
                 "failure_code": "empty", "evidence_digest": "a"*64, "source_event_id": f"reading-{i}",
                 "occurred_at": f"2026-11-23T19:00:{i:02d}Z", "outcome": "failure"}, **changes)


def decisions(calls):
    def post(origin, path, packet, timeout):
        calls.append(packet["state"])
        assert origin == "http://127.0.0.1:11437" and path == "/v1/decide"
        return {"probabilities": {"diagnosis": {k: int(k == "CHECK_PRODUCER") for k in OPTIONS}}}
    return post


def test_native_replay_and_source_scope():
    def ident(event, when):
        return adapt_reflex_analysis({"events": [event]}, fallback_ts_us=when)[0].event_id
    e = sample(occurred_at=None)
    assert ident(e, 1) == ident(dict(e, occurrences=300), 2)
    assert ident(e, 1) != ident(dict(e, repository="other/monag"), 1)
    assert ident(e, 1) != ident(dict(e, source_event_id="different"), 1)


@pytest.mark.parametrize("category", ["transport-unavailable", None, ["unexpected"], "a" * 65, "raw log text"])
def test_advisory_uses_only_the_bounded_first_category(tmp_path, category):
    calls = []
    with UrtLogStore(tmp_path) as store:
        event = sample(failure_code="github-name-resolution", failure_category=category)
        first = observe_check(store, event, principal="ops", post_json=decisions(calls))
        record = store.get_record(first["event_id"])
        state, = calls
        assert state["cause"] == "github-name-resolution"
        if category == "transport-unavailable":
            assert state["failure_category"] == record.metadata["failure_category"] == category
        else:
            assert "failure_category" not in state and "failure_category" not in record.metadata
        replay = observe_check(store, dict(event, failure_category="different"), principal="ops", post_json=decisions(calls))
        assert replay["replay"] and replay["receipt"] == first["receipt"]
        assert len(calls) == 1


def test_first_repeat_recovery_regression_and_late_record(tmp_path):
    calls = []
    with UrtLogStore(tmp_path) as store:
        def ingest(event):
            return observe_check(store, event, principal="ops", post_json=decisions(calls))
        opened = ingest(sample())
        assert opened["advice"] == "received"
        assert store.get_record(opened["receipt"]).causation_id == opened["event_id"]
        assert ingest(sample(occurrences=800))["replay"]
        assert ingest(sample(3))["episode"] == opened["event_id"]
        assert ingest(sample(2, outcome="success"))["transition"] == "historical"
        assert ingest(sample(4, outcome="success"))["transition"] == "recovered"
        assert "advice" not in ingest(sample())
        assert ingest(sample(5))["episode"] != opened["event_id"]
        assert ingest(sample(6, task_id="second-target"))["advice"] == "received"
        assert ingest(sample(7, failure_code="unreadable"))["advice"] == "received"
        assert ingest(sample(8, repository="other/repo"))["advice"] == "received"
        assert len(calls) == 5
        assert set(calls[0]) == {"repository", "check", "cause"}
        with pytest.raises(ValueError, match="conflicting evidence"):
            ingest(sample(1, evidence_digest="c"*64))


def test_retry_works_after_restart_and_skips_closed_episodes(tmp_path, monkeypatch):
    calls = []
    clock = [1_000_000_000_000]
    monkeypatch.setattr("urtlog.facts.time.time_ns", lambda: clock[0])

    def offline(*args):
        raise ConnectionError
    with UrtLogStore(tmp_path) as store:
        failure = observe_check(store, sample(), principal="dev", post_json=offline)
        assert failure["advice"] == "pending"
        assert observe_check(store, sample(), principal="dev", post_json=offline)["reason"] == "retry_backoff"
        observe_check(store, sample(2, task_id="closed"), principal="dev", post_json=offline)
        observe_check(store, sample(3, task_id="closed", outcome="success"), principal="dev", post_json=offline)
    with UrtLogStore(tmp_path) as store:
        assert retry_facts(store, principal="dev", post_json=decisions(calls)) == []
        clock[0] += 61_000_000_000
        assert retry_facts(store, principal="other", post_json=decisions(calls)) == []
        assert retry_facts(store, principal="dev", post_json=decisions(calls))[0]["episode"] == failure["event_id"]
        assert retry_facts(store, principal="dev", post_json=decisions(calls)) == []
    assert len(calls) == 1


def test_concurrent_imports_ask_once(tmp_path):
    calls = []
    with UrtLogStore(tmp_path):
        pass
    def run(_):
        with UrtLogStore(tmp_path) as store:
            return observe_check(store, sample(), principal="ops", post_json=decisions(calls))
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(run, range(4)))
    assert len({r["receipt"] for r in results}) == len(calls) == 1


def test_plain_delivery_group_never_triggers_review(tmp_path, capsys):
    analysis = tmp_path / "analysis.json"
    analysis.write_text(json.dumps({"schema": "reflex.analysis/v1", "events": [
        sample(event_type="delivery.observation", occurrences=666)
    ]}))
    assert main(["--state", str(tmp_path), "ingest", "--source", "reflex", "--file", str(analysis), "--advise-facts"]) == 0
    assert json.loads(capsys.readouterr().out)["facts"] == []


def test_stream_recovers_from_malformed_input_and_flushes_receipt(tmp_path):
    from io import StringIO
    from urtlog.facts import stream_facts
    e = sample(outcome="success", schema="reflex.observation/v1")
    stream, output = StringIO("invalid\n" + json.dumps(e) + "\n"), StringIO()
    with UrtLogStore(tmp_path) as store:
        assert stream_facts(store, stream, output, principal="ops") == 1
        error, result = map(json.loads, output.getvalue().splitlines())
        assert error["error"] and result["transition"] == "healthy"
        observation = store.get_record(result["event_id"])
        native = store.get_record(observation.metadata["reflex_event_id"])
        assert native.outputs[0] in observation.inputs


def test_moved_envelope_preserves_producer_evidence(tmp_path):
    proof = "sha256:" + "c" * 64
    calls = []
    event = sample(exemplar_ref=proof)
    archived = dict(event, evidence_digest="b" * 64, source="archive.jsonl", line=8)
    with UrtLogStore(tmp_path) as store:
        first = observe_check(store, event, principal="ops", post_json=decisions(calls))
        replay = observe_check(store, archived, principal="ops", post_json=decisions(calls))
        assert replay["receipt"] == first["receipt"] and replay["replay"] and len(calls) == 1
        for changed in (dict(archived, exemplar_ref="sha256:" + "d"*64), dict(event, exemplar_ref=None)):
            with pytest.raises(ValueError, match="conflicting evidence"):
                observe_check(store, changed, principal="ops", post_json=decisions(calls))


def test_pre_upgrade_record_binds_only_from_original_envelope(tmp_path):
    calls = []
    original = sample()
    marked = dict(original, exemplar_ref="sha256:" + "c" * 64)
    moved = dict(marked, evidence_digest="e" * 64)
    with UrtLogStore(tmp_path) as store:
        first = observe_check(store, original, principal="ops", post_json=decisions(calls))
        with pytest.raises(ValueError, match="conflicting evidence"):
            observe_check(store, moved, principal="ops", post_json=decisions(calls))
        assert observe_check(store, marked, principal="ops", post_json=decisions(calls))["receipt"] == first["receipt"]
    with UrtLogStore(tmp_path) as store:
        assert observe_check(store, moved, principal="ops", post_json=decisions(calls))["replay"]
    assert len(calls) == 1
