"""Unit tests for decomposed UrtDecisionAdvisor.decide_next_operation helpers."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from urtlog.adapters import PolyglotUriCatalog
from urtlog.decision import UrtDecisionAdvisor
from urtlog.poa_catalog import ISSUER, SCHEMA
from urtlog.sdk import UrtClient
from urtlog.security import AccessContext


def _signed_snapshot(declarations: list[dict[str, object]], *, offset_end_s: int = 180) -> dict[str, object]:
    now = datetime.now(timezone.utc)
    contract = {"schema": SCHEMA, "issuer": ISSUER, "declarations": declarations}
    body = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return {
        **contract,
        "revision": "sha256:" + sha256(body.encode("utf-8")).hexdigest(),
        "issued_at": (now - timedelta(seconds=10)).isoformat(),
        "expires_at": (now + timedelta(seconds=offset_end_s)).isoformat(),
    }


def _seed_op(client: UrtClient, op_uri: str = "proc://demo/health/check") -> PolyglotUriCatalog:
    decls = [
        {
            "uri": op_uri,
            "system": "demo",
            "kind": "query",
            "desc": "Read health check",
            "effects": ["read"],
            "urn": None,
            "aliases": [],
            "canonical": True,
        }
    ]
    payload = _signed_snapshot(decls)
    with mock.patch("urtlog.registry.fetch_poa_catalog", return_value=payload):
        client.registry.refresh_poa_catalog()
    catalog = PolyglotUriCatalog()
    catalog.register_python(op_uri, lambda *_a: {"ok": True}, effects=("read",), required_permissions=("assistant",))
    return catalog


def _make_advisor(
    client: UrtClient,
    monkeypatch: pytest.MonkeyPatch,
    *,
    catalog: PolyglotUriCatalog | None = None,
    post_json: Any = None,
    transport: str = "ollama-systemone",
    model: str = "d1-ultra",
) -> tuple[UrtDecisionAdvisor, AccessContext]:
    monkeypatch.delenv("URTLOG_D1_2B_URL", raising=False)
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}), max_sensitivity="internal")
    advisor = UrtDecisionAdvisor(
        client.store,
        client.registry,
        catalog=catalog,
        model=model,
        transport=transport,
        post_json=post_json or (lambda *_a: {}),
    )
    return advisor, ctx


def test_decide_next_operation_empty_unavailable_and_tie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with UrtClient(tmp_path / "empty", source="heyasa", repository="heyasa/heyasa") as client:
        advisor, ctx = _make_advisor(client, monkeypatch)
        empty = advisor.decide_next_operation(ctx, "Check health")
        assert empty["reason"] == "empty_registry_candidates"
        assert empty["status"] == "blocked"

    def _boom(*_a: Any) -> dict[str, Any]:
        raise TimeoutError("timed out")

    with UrtClient(tmp_path / "err", source="heyasa", repository="heyasa/heyasa") as client:
        cat = _seed_op(client)
        adv2, ctx2 = _make_advisor(client, monkeypatch, catalog=cat, post_json=_boom)
        unavail = adv2.decide_next_operation(ctx2, "Check health")
        assert unavail["reason"] == "decision_unavailable:TimeoutError"
        assert "timed out" in unavail["error"]

    with UrtClient(tmp_path / "tie", source="heyasa", repository="heyasa/heyasa") as client:
        cat = _seed_op(client)
        adv3, ctx3 = _make_advisor(
            client,
            monkeypatch,
            catalog=cat,
            transport="oqllm",
            post_json=lambda _o, _p, payload, _t: {
                "probabilities": {
                    "selected_operation": {k: 0.25 for k in payload["questions"][0]["options"]}
                }
            },
        )
        tie = adv3.decide_next_operation(ctx3, "Check health")
        assert tie["reason"] == "ambiguous_tie"


def test_decide_next_operation_abstain_systemone_shapes_and_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert UrtDecisionAdvisor._extract_systemone_probabilities(
        {"results": {"selected_operation": {"scores": {"a": 1.0}}}}
    ) == {"a": 1.0}
    assert UrtDecisionAdvisor._extract_systemone_probabilities(
        {"questions": {"selected_operation": {"distribution": {"b": 1.0}}}}
    ) == {"b": 1.0}
    assert UrtDecisionAdvisor._extract_systemone_probabilities({}) is None

    with UrtClient(tmp_path / "abs", source="heyasa", repository="heyasa/heyasa") as client:
        cat = _seed_op(client)

        def _abstain(_o: str, _p: str, payload: dict[str, Any], _t: float) -> dict[str, Any]:
            opts = list(payload["questions"]["selected_operation"]["criteria"])
            probs = {k: (0.7 if k == "NO_MATCH" else 0.1) for k in opts}
            return {"results": {"selected_operation": {"probabilities": probs}}}

        adv, ctx = _make_advisor(client, monkeypatch, catalog=cat, post_json=_abstain)
        abstained = adv.decide_next_operation(ctx, "Check health", now_us=1_700_000_000_000_000)
        assert abstained["status"] == "no_match"
        assert abstained["reason"] == "model_abstained"
        assert client.store.get_record(abstained["decision_event_id"]) is not None

    with UrtClient(tmp_path / "chg", source="heyasa", repository="heyasa/heyasa") as client:
        cat = _seed_op(client)

        def _mutate_during_call(_o: str, _p: str, payload: dict[str, Any], _t: float) -> dict[str, Any]:
            empty_snap = _signed_snapshot([])
            with mock.patch("urtlog.registry.fetch_poa_catalog", return_value=empty_snap):
                client.registry.refresh_poa_catalog()
            opts = list(payload["questions"]["selected_operation"]["criteria"])
            chosen = next(k for k in opts if k.startswith("op_"))
            probs = {k: (0.85 if k == chosen else 0.05) for k in opts}
            return {"questions": {"selected_operation": {"distribution": probs}}}

        adv2, ctx2 = _make_advisor(client, monkeypatch, catalog=cat, post_json=_mutate_during_call)
        changed = adv2.decide_next_operation(ctx2, "Check health", now_us=1_700_000_000_000_000)
        assert changed["reason"] == "registry_candidate_changed"
