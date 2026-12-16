"""Exercise the actual local System One response shape without a live service."""
import pytest

from urtlog import AccessContext, UrtClient
from urtlog.decision import UrtDecisionAdvisor

MODEL = "d1:2b"
URL = "http://127.0.0.1:11434"
CTX = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
CHOICE = {"id": "route", "question": "Next?", "options": {"inspect": "Inspect", "CLARIFY": "Ask"}}


def test_pinned_local_origin(monkeypatch):
    monkeypatch.delenv("URTLOG_D1_2B_URL", raising=False)
    monkeypatch.delenv("URTLOG_D1_MODEL", raising=False)
    monkeypatch.delenv("URTLOG_OQLLM_URL", raising=False)
    default = UrtDecisionAdvisor(None, None)
    assert (default.model, default.transport, default.origin) == (MODEL, "oqllm", "http://127.0.0.1:11437")
    for private_port in (11433, 18862):
        monkeypatch.setenv("URTLOG_D1_2B_URL", f"http://127.0.0.1:{private_port}")
        with pytest.raises(ValueError):
            UrtDecisionAdvisor(None, None)
    monkeypatch.setenv("URTLOG_D1_2B_URL", "https://example.org")
    with pytest.raises(ValueError):
        UrtDecisionAdvisor(None, None, model=MODEL)
    monkeypatch.setenv("URTLOG_D1_2B_URL", URL)
    with pytest.raises(ValueError):
        UrtDecisionAdvisor(None, None, model=MODEL, base_url="http://127.0.0.1:9876")
    stale = UrtDecisionAdvisor(None, None, model="d1:3b")
    assert (stale.model, stale.origin) == (MODEL, URL)


def test_native_decisions_remain_advisory(tmp_path, monkeypatch):
    monkeypatch.setenv("URTLOG_D1_2B_URL", URL)
    def respond(origin, path, body, timeout):
        assert (origin, path) == (URL, "/v1/systemone")
        assert body["state"] == "queue" and body["model"] == MODEL
        assert body["questions"]["route"]["criteria"] == CHOICE["options"]
        assert body["questions"]["rank"]["criteria"] == ["low", "high"]
        return {"model": MODEL, "answers": {
            "route": {"type": "choice", "choice": "inspect", "probabilities": {"inspect": .9, "CLARIFY": .1}},
            "sure": {"type": "noul", "noul": .8},
            "rank": {"type": "score", "score": 1, "probabilities": {"0": .4, "1": .6}},
        }}
    with UrtClient(tmp_path / "store", source="bench", repository="uritime/urtlog") as client:
        advisor = UrtDecisionAdvisor(client.store, client.registry, model=MODEL, post_json=respond)
        verdict = advisor.decide_choice_questions(CTX, {"state": "queue", "questions": [
            CHOICE, {"id": "sure", "question": "Ready?", "type": "noul"},
            {"id": "rank", "question": "Urgent?", "type": "score", "options": ["low", "high"]},
        ]})
        assert verdict["answers"] == {"route": "inspect", "sure": "true", "rank": "high"}
        assert verdict["model"] == MODEL and verdict["advisory_only"]
        assert not verdict["executed"] and not verdict["execution_allowed"]


@pytest.mark.parametrize("model,choice,dist", [
    ("d1:3b", "inspect", {"inspect": .9, "CLARIFY": .1}),
    (MODEL, "inspect", {"inspect": .2, "CLARIFY": .8}),
    (MODEL, "inspect", {"inspect": .5, "CLARIFY": .5}),
    (MODEL, "inspect", {"inspect": .9}),
    (MODEL, "inspect", None),
])
def test_wrong_or_ambiguous_decisions_are_blocked(monkeypatch, model, choice, dist):
    monkeypatch.setenv("URTLOG_D1_2B_URL", URL)
    response = {"model": model, "answers": {"route": {
        "type": "choice", "choice": choice, "probabilities": dist}}}
    advisor = UrtDecisionAdvisor(None, None, model=MODEL, post_json=lambda *args: response)
    verdict = advisor.decide_choice_questions(CTX, {"state": "queue", "questions": [CHOICE]})
    assert verdict["status"] == "blocked" and not verdict["answers"] and not verdict["executed"]


def test_stale_settings_use_typed_oqllm_and_reject_wrong_model(monkeypatch):
    monkeypatch.delenv("URTLOG_D1_2B_URL", raising=False)
    monkeypatch.setenv("URTLOG_D1_MODEL", "d1:3b")
    monkeypatch.setenv("URTLOG_OQLLM_URL", URL)
    calls = []

    def mismatch(origin, path, body, timeout):
        calls.append((origin, path, body["model"]))
        return {"model": "d1:3b", "probabilities": {"route": {"inspect": .9, "CLARIFY": .1}}}

    advisor = UrtDecisionAdvisor(None, None, post_json=mismatch)
    verdict = advisor.decide_choice_questions(CTX, {"state": "queue", "questions": [CHOICE]})
    assert calls == [(URL, "/v1/decide", MODEL)]
    assert verdict["status"] == "blocked" and not verdict["executed"]
