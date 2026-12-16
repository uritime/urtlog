from concurrent.futures import ThreadPoolExecutor
from http.client import IncompleteRead
import json
from urllib.error import HTTPError, URLError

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


def test_timeout_is_durable_and_successful_retry_keeps_the_episode(tmp_path, monkeypatch):
    wall_ns = 1_800_000_000_000_000_000
    now = [wall_ns]
    monotonic = [0]
    monkeypatch.setattr("urtlog.facts.time.time_ns", lambda: now[0])
    monkeypatch.setattr("urtlog.facts.time.monotonic_ns", lambda: monotonic[0])

    def timeout(origin, path, packet, limit):
        assert limit == packet["timeout"] == 35
        monotonic[0] += 35_000_000_000
        now[0] += 35_000_000_000
        raise TimeoutError("private provider message")

    with UrtLogStore(tmp_path) as store:
        first = observe_check(store, sample(), principal="ops", post_json=timeout)
        assert first["advice"] == "pending" and first["reason"] == "TimeoutError"
        assert first["elapsed_ms"] == 35000

    with UrtLogStore(tmp_path) as store:
        started = store.get_record(first["attempt_id"])
        failed = store.get_record(first["error_event_id"])
        assert (started.status, failed.status, failed.stage) == ("started", "failed", "completed")
        assert started.run_id == failed.run_id == first["episode"] == started.causation_id
        assert failed.causation_id == started.event_id == failed.metadata["attempt_id"]
        assert (failed.repository, failed.owner_principal) == ("semcod/monag", "ops")
        assert failed.metadata["failure_kind"] == "timeout"
        assert failed.metadata["error_type"] == "TimeoutError"
        assert failed.metadata["elapsed_ms"] == (failed.urt.end_us - failed.urt.start_us) / 1000 == 35000
        assert failed.urt.at_us == failed.urt.end_us
        assert failed.metadata["timeout_seconds"] == started.metadata["timeout_seconds"] == 35
        assert failed.metadata["retry_not_before_us"] == wall_ns // 1000 + 60_000_000
        before = store.conn.execute("SELECT count(*) FROM events").fetchone()[0]
        assert observe_check(store, sample(), principal="ops", post_json=timeout)["reason"] == "retry_backoff"
        assert retry_facts(store, principal="ops", post_json=timeout) == []
        assert store.conn.execute("SELECT count(*) FROM events").fetchone()[0] == before

        now[0] = wall_ns + 60_000_000_000
        calls = []
        def reply(*args):
            monotonic[0] += 100_000_000
            return decisions(calls)(*args)
        retried, = retry_facts(store, principal="ops", post_json=reply)
        receipt = store.get_record(retried["receipt"])
        assert receipt.run_id == receipt.causation_id == first["episode"]
        assert receipt.metadata["attempt_id"] != started.event_id
        assert store.get_record(receipt.metadata["attempt_id"]).run_id == first["episode"]
        assert receipt.metadata["elapsed_ms"] == (receipt.urt.end_us - receipt.urt.start_us) / 1000 == 100
        assert observe_check(store, sample(), principal="ops", post_json=reply)["receipt"] == receipt.event_id
        assert len(calls) == 1
    assert "private provider message" not in (tmp_path / "events.jsonl").read_text()


@pytest.mark.parametrize(("error", "kind", "http_status"), [
    (HTTPError("http://private-host/", 503, "private provider message", {}, None), "http_error", 503),
    (URLError(TimeoutError("private provider message")), "timeout", None),
    (URLError(ConnectionRefusedError("private provider message")), "transport_error", None),
    (IncompleteRead(b"private provider message"), "transport_error", None),
    (None, "invalid_response", None),
])
def test_provider_failure_records_only_diagnostic_fields(tmp_path, error, kind, http_status):
    def respond(*args):
        if error:
            raise error
        return {"probabilities": {"diagnosis": "private provider message"}}

    with UrtLogStore(tmp_path) as store:
        result = observe_check(store, sample(), principal="ops", post_json=respond)
        failed = store.get_record(result["error_event_id"])
        assert failed.metadata["failure_kind"] == kind
        assert failed.metadata.get("http_status") == http_status
        assert failed.urt.urt_kind == "interval"
    journal = (tmp_path / "events.jsonl").read_text()
    assert "private provider message" not in journal and "private-host" not in journal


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


def test_malformed_source_location_preserves_later_stream_receipts(tmp_path, monkeypatch, capsys):
    from io import StringIO

    valid = sample(outcome="success", schema="reflex.observation/v1")
    invalid = dict(valid, source_event_id="invalid", line={"position": 7})
    stream = [invalid, valid, valid]
    monkeypatch.setattr("sys.stdin", StringIO("".join(json.dumps(row) + "\n" for row in stream)))
    assert main(["--state", str(tmp_path), "ingest-facts"]) == 1
    error, healthy, replay = map(json.loads, capsys.readouterr().out.splitlines())
    assert "source line" in error["error"]
    assert healthy["transition"] == "healthy"
    assert replay["event_id"] == healthy["event_id"] and replay["replay"]
    with UrtLogStore(tmp_path) as store:
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE source='reflex'").fetchone()[0] == 1


def test_mixed_analysis_keeps_receipts_order_counts_and_proposals(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr("urtlog.facts._post_loopback_json", decisions(calls))
    opened = sample(1)
    recovery = sample(2, outcome="success")
    invalid = dict(opened, source_event_id="invalid", line=["private input"])
    plain = sample(3, event_type="delivery.observation")
    proposal = {"proposal_id": "proposal-1", "title": "Inspect source lines"}
    analysis = tmp_path / "mixed.json"
    analysis.write_text(json.dumps({"schema": "reflex.analysis/v1", "events": [recovery, invalid, plain, opened],
                                    "proposals": [proposal]}))
    args = ["--state", str(tmp_path), "ingest", "--source", "reflex", "--file", str(analysis), "--advise-facts"]
    for expected_count in (4, 0):
        assert main(args) == 1
        report = json.loads(capsys.readouterr().out)
        assert report["inserted"] == expected_count
        errors = [row for row in report["facts"] if "error" in row]
        assert len(errors) == 1 and "source line" in errors[0]["error"]
        assert "private input" not in errors[0]["error"]
        success, recovered = [row for row in report["facts"] if "error" not in row]
        assert success["transition"] == "opened" and recovered["transition"] == "recovered"
        assert success["episode"] == recovered["episode"]
        assert success["replay"] == recovered["replay"] == (expected_count == 0)
    assert len(calls) == 1


@pytest.mark.parametrize(("line", "expected"), [(None, 0), ("", 0), ("07", 7), (7, 7), (7.0, 7)])
def test_reflex_evidence_keeps_supported_source_line_forms(line, expected):
    record, = adapt_reflex_analysis({"events": [sample(line=line)]})
    assert record.inputs[0].urn.endswith(f":{expected}")


@pytest.mark.parametrize("line", [False, -1, 1.5, [], {}, "unknown", float("inf")])
def test_reflex_rejects_unusable_source_lines_without_echoing_input(line):
    with pytest.raises(ValueError, match="^invalid Reflex source line$"):
        adapt_reflex_analysis({"events": [sample(line=line)]})


def test_deferred_cli_persists_independent_checks_and_retry_after_restart(tmp_path, monkeypatch, capsys):
    from io import StringIO

    first = sample(1, schema="reflex.observation/v1")
    second = sample(2, schema="reflex.observation/v1", operation="dev.build")
    recovered = dict(first, source_event_id="healthy", occurred_at="2026-11-23T19:00:03Z", outcome="success")
    context = ["--state", str(tmp_path), "--principal", "ops"]
    monkeypatch.setattr("urtlog.facts._advise", lambda *args: pytest.fail("ingest waited on the model"))
    def ingest(*events):
        monkeypatch.setattr("sys.stdin", StringIO("".join(json.dumps(event) + "\n" for event in events)))
        assert main(context + ["ingest-facts", "--defer-advice"]) == 0
        return [json.loads(line) for line in capsys.readouterr().out.splitlines()]

    opened, other, repeat, closed = ingest(first, second, second, recovered)
    assert opened["advice"] == other["advice"] == repeat["advice"] == "queued"
    assert repeat["replay"] and repeat["episode"] == other["episode"]
    assert closed["transition"] == "recovered" and closed["episode"] == opened["episode"]
    monkeypatch.undo()
    calls = []
    with UrtLogStore(tmp_path) as store:
        assert retry_facts(store, principal="different-owner", post_json=decisions(calls)) == []
        result, = retry_facts(store, principal="ops", post_json=decisions(calls))
        assert result["episode"] == other["episode"]
        assert retry_facts(store, principal="ops", post_json=decisions(calls)) == []
    replay, = ingest(second)
    assert replay["advice"] == "recorded" and replay["receipt"] == result["receipt"]
    assert len(calls) == 1


def test_deferred_input_continues_while_worker_is_waiting_on_model(tmp_path):
    from threading import Event

    entered, release = Event(), Event()
    def blocked_model(*args):
        entered.set()
        assert release.wait(10)
        return decisions([])(*args)

    with UrtLogStore(tmp_path) as store:
        opened = observe_check(store, sample(), principal="ops", defer_advice=True)
    def worker():
        with UrtLogStore(tmp_path) as store:
            return retry_facts(store, principal="ops", post_json=blocked_model)
    def ingest():
        with UrtLogStore(tmp_path) as store:
            # The same check must be accepted even while its first advice is in flight.
            repeat = observe_check(store, sample(2), principal="ops", defer_advice=True)
            independent = observe_check(store, sample(3, operation="dev.build"), principal="ops", defer_advice=True)
            return repeat, independent
    with ThreadPoolExecutor(2) as pool:
        pending = pool.submit(worker)
        try:
            assert entered.wait(5)
            repeat, other = pool.submit(ingest).result(timeout=3)
            assert repeat["episode"] == opened["episode"] and other["episode"] != opened["episode"]
            assert repeat["advice"] == other["advice"] == "queued"
        finally:
            release.set()
        advice, = pending.result()
    assert advice["episode"] == opened["episode"]


def test_reflex_readback_does_not_create_fresh_evidence_or_hide_derived_proposals(tmp_path):
    from urtlog.facts import ingest_analysis_facts

    native = {
        "event_type": "observation.tool", "source_event_id": "sample-41",
        "occurred_at": "2026-11-25T09:00:00Z", "repository": "semcod/planfile",
        "operation": "ops.queue", "outcome": "failure", "summary": "queue unavailable",
    }
    original = adapt_reflex_analysis({"events": [native]})[0]
    readback = {**native, "event_type": "urtlog.event", "source_event_id": original.event_id,
                "metadata": {"tool": "reflex"}}
    proposal = {"proposal_id": "episode-review", "title": "Review queue failures",
                "target_repository": "semcod/planfile"}
    report = {"events": [readback, native], "proposals": [proposal]}
    with UrtLogStore(tmp_path) as store:
        assert store.append(original)
        inserted, facts = ingest_analysis_facts(store, report, principal="ops")
        assert (inserted, facts) == (1, [])
    with UrtLogStore(tmp_path) as store:
        assert ingest_analysis_facts(store, report, principal="ops") == (0, [])
        counts = dict(store.conn.execute("SELECT kind, count(*) FROM events GROUP BY kind"))
        assert counts == {"intent": 1, "log": 1}
    assert [record.kind for record in adapt_reflex_analysis(report)] == ["log", "intent"]


def test_retry_facts_honors_urtlog_oqllm_url_env(tmp_path, monkeypatch):
    monkeypatch.delenv("URTLOG_OQLLM_URL", raising=False)
    seen = []

    def capture(origin, path, packet, timeout):
        seen.append((origin, path))
        return {"probabilities": {"diagnosis": {k: int(k == "CHECK_PRODUCER") for k in OPTIONS}}}

    with UrtLogStore(tmp_path) as store:
        assert observe_check(store, sample(1), principal="ops", post_json=capture)["advice"] == "received"
        monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11449")
        observe_check(store, sample(2, operation="dev.test"), principal="ops", defer_advice=True)
        retried = retry_facts(store, principal="ops", post_json=capture)
        assert len(retried) == 1 and retried[0]["advice"] == "received"
    assert seen == [("http://127.0.0.1:11437", "/v1/decide"), ("http://127.0.0.1:11449", "/v1/decide")]


def test_retry_facts_exponential_backoff_and_cap(tmp_path, monkeypatch):
    from urtlog.facts import MAX_ADVICE_BACKOFF_US, _advice_backoff_us

    wall_ns = 1_800_000_000_000_000_000
    now = [wall_ns]
    monkeypatch.setattr("urtlog.facts.time.time_ns", lambda: now[0])
    monkeypatch.setattr("urtlog.facts.time.monotonic_ns", lambda: now[0] - wall_ns)
    calls = []

    def fail_503(origin, path, packet, limit):
        calls.append(packet["state"]["check"])
        raise HTTPError(origin + path, 503, "offline", {}, None)

    with UrtLogStore(tmp_path) as store:
        first = observe_check(store, sample(1), principal="ops", post_json=fail_503)
        err1 = store.get_record(first["error_event_id"])
        assert (err1.metadata["consecutive_failures"], err1.metadata["backoff_seconds"]) == (1, 60)
        assert err1.metadata["retry_not_before_us"] == wall_ns // 1000 + 60_000_000

        now[0] += 60_000_000_000
        second, = retry_facts(store, principal="ops", limit=1, post_json=fail_503)
        err2 = store.get_record(second["error_event_id"])
        assert (err2.metadata["consecutive_failures"], err2.metadata["backoff_seconds"]) == (2, 120)
        assert err2.metadata["retry_not_before_us"] == now[0] // 1000 + 120_000_000

        # At +60s we are still inside the 120s backoff window: must skip backed-off episode and still serve ready ones.
        now[0] += 60_000_000_000
        before = store.conn.execute("SELECT count(*) FROM events").fetchone()[0]
        assert retry_facts(store, principal="ops", limit=1, post_json=fail_503) == []
        assert store.conn.execute("SELECT count(*) FROM events").fetchone()[0] == before
        ready = observe_check(store, sample(2, operation="dev.build"), principal="ops", defer_advice=True)
        retried, = retry_facts(store, principal="ops", limit=1, post_json=fail_503)
        assert retried["episode"] == ready["episode"]

        now[0] += 60_000_000_000
        third, = [r for r in retry_facts(store, principal="ops", limit=2, post_json=fail_503) if r["episode"] == first["episode"]]
        assert store.get_record(third["error_event_id"]).metadata["backoff_seconds"] == 240
    assert _advice_backoff_us(10) == MAX_ADVICE_BACKOFF_US and calls == [
        "ops.snapshot", "ops.snapshot", "dev.build", "ops.snapshot", "dev.build"
    ]


def test_facts_validates_loopback_oqllm_origin_and_normalizes_trailing_slash(tmp_path, monkeypatch):
    seen = []

    def capture(origin, path, packet, timeout):
        seen.append((origin, path))
        return {"probabilities": {"diagnosis": {k: int(k == "CHECK_PRODUCER") for k in OPTIONS}}}

    monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:19437/")
    with UrtLogStore(tmp_path) as store:
        assert observe_check(store, sample(1), principal="ops", post_json=capture)["advice"] == "received"
        monkeypatch.setenv("URTLOG_OQLLM_URL", "http://192.0.2.10:11437")
        rejected = observe_check(store, sample(2, operation="dev.lint"), principal="ops", post_json=capture)
        assert rejected["advice"] == "pending" and rejected["reason"] == "ValueError"
        err = store.get_record(rejected["error_event_id"])
        assert err.metadata["failure_kind"] == "invalid_response"
    assert seen == [("http://127.0.0.1:19437", "/v1/decide")]


def test_http_410_is_not_retried_on_same_profile_and_other_facts_continue(tmp_path, monkeypatch):
    now = [1_800_000_000_000_000_000]
    monkeypatch.setattr("urtlog.facts.time.time_ns", lambda: now[0])
    calls = []

    def gone(origin, path, packet, timeout):
        calls.append(packet["model"])
        raise HTTPError(origin + path, 410, "private provider message", {}, None)

    with UrtLogStore(tmp_path) as store:
        first = observe_check(store, sample(), principal="ops", post_json=gone)
        assert (first["advice"], first["http_status"], first["model"]) == ("blocked", 410, "d1:2b")
        failed = store.get_record(first["error_event_id"])
        assert failed.metadata["retry_policy"] == "decision_profile_change"
        assert "retry_not_before_us" not in failed.metadata
        assert "private provider message" not in str(failed)
        queued = observe_check(store, sample(2, operation="dev.build"), principal="ops", defer_advice=True)

    now[0] += 60_000_000_000
    with UrtLogStore(tmp_path) as store:
        sent = []
        next_fact, = retry_facts(store, principal="ops", limit=1, post_json=decisions(sent))
        assert next_fact["episode"] == queued["episode"]
        assert calls == ["d1:2b"]
        assert len(sent) == 1
        assert retry_facts(store, principal="ops", post_json=gone) == []

        monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11438")
        def changed_profile(origin, path, packet, timeout):
            assert origin == "http://127.0.0.1:11438"
            return {"probabilities": {"diagnosis": {k: int(k == "CHECK_PRODUCER") for k in OPTIONS}}}

        retry, = retry_facts(store, principal="ops", post_json=changed_profile)
        assert (retry["episode"], retry["advice"]) == (first["episode"], "received")
        assert retry_facts(store, principal="ops", post_json=gone) == []
