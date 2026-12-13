"""Tests for HiL statuses, stages, store.hil_timeline, and GET /v1/hil-timeline."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import threading
import urllib.error
import urllib.request

import pytest

from urtlog import (
    AccessContext,
    Custody,
    OperationUri,
    UnifiedRegistry,
    UrtEventRecord,
    UrtLogStore,
    UrtServiceFacade,
    UrtTime,
    UrnVault,
    build_rest_server,
    parse_dsl_line,
)
from urtlog.dsl import VALID_STAGES, VALID_STATUSES
from urtlog.uribus_pilot import _TERMINAL_STATUSES


def _admin_ctx(principal: str = "heyasa") -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=frozenset({"admin", "assistant", "ops"}),
        groups=frozenset({"ops"}),
        max_sensitivity="secret",
    )


def test_hil_statuses_stages_and_dsl_roundtrip() -> None:
    assert {"awaiting_human", "approved", "rejected", "deployed"}.issubset(VALID_STATUSES)
    assert {"awaiting_human", "human_decided", "dispatched", "deployed", "verified"}.issubset(VALID_STAGES)
    assert "deployed" in _TERMINAL_STATUSES

    for status, expected_stage in (
        ("awaiting_human", "awaiting_human"),
        ("approved", "human_decided"),
        ("rejected", "human_decided"),
        ("deployed", "deployed"),
    ):
        rec = UrtEventRecord(
            event_id=f"evt-{status}",
            kind="log",
            source="cotutorial",
            urt=UrtTime(at_us=1_700_000_000_000_000),
            uri=OperationUri.parse("proc://cotutorial/step/run_1/step_8"),
            status=status,
            actor="executor:cotutorial-shell",
        )
        assert rec.stage == expected_stage
        parsed = parse_dsl_line(rec.to_dsl())
        assert parsed.status == status

    verified = UrtEventRecord(
        event_id="evt-verified",
        kind="log",
        source="cotutorial",
        urt=UrtTime(at_us=1_700_000_000_000_500),
        uri=OperationUri.parse("proc://cotutorial/verify/run_1/step_8"),
        status="succeeded",
        stage="verified",
        actor="verifier:cotutorial-probe",
    )
    assert verified.stage == "verified"


def test_store_hil_timeline_and_rest_endpoint(tmp_path: Path) -> None:
    ctx = _admin_ctx("heyasa")
    isolated = AccessContext(principal="stranger", roles=frozenset(), groups=frozenset(), max_sensitivity="public")
    run_id = "run_hil_demo_1"

    with (
        closing(UrtLogStore(tmp_path)) as store,
        closing(UnifiedRegistry(tmp_path, policy=store.policy)) as registry,
    ):
        store.append_many(
            [
                UrtEventRecord(
                    event_id="evt-t0",
                    kind="intent",
                    source="cotutorial",
                    urt=UrtTime(at_us=1_700_000_000_001_000),
                    uri=OperationUri.parse("proc://cotutorial/step/run_hil_demo_1/step-8"),
                    status="planned",
                    stage="commissioned",
                    sensitivity="restricted",
                    run_id=run_id,
                    actor="agent:antigravity",
                    owner_principal="heyasa",
                    metadata={"step_id": "step-8"},
                    custody=Custody(commissioned_by="agent:antigravity", executed_by="agent:antigravity"),
                ),
                UrtEventRecord(
                    event_id="evt-t1",
                    kind="log",
                    source="cotutorial",
                    urt=UrtTime(at_us=1_700_000_000_002_000),
                    uri=OperationUri.parse("proc://cotutorial/step/run_hil_demo_1/step-8"),
                    status="awaiting_human",
                    sensitivity="restricted",
                    run_id=run_id,
                    causation_id="evt-t0",
                    actor="service:cotutorial",
                    owner_principal="heyasa",
                    metadata={"step_id": "step-8", "request_id": "dec_0123456789abcdef"},
                ),
                UrtEventRecord(
                    event_id="evt-t2",
                    kind="log",
                    source="tellmesh",
                    urt=UrtTime(at_us=1_700_000_000_003_000),
                    uri=OperationUri.parse("proc://cotutorial/step/run_hil_demo_1/step-8"),
                    status="approved",
                    sensitivity="restricted",
                    run_id=run_id,
                    causation_id="evt-t1",
                    actor="human:pa:308a75",
                    owner_principal="heyasa",
                    metadata={"step_id": "step-8", "request_id": "dec_0123456789abcdef", "receipt_id": "rcpt_tm_1234"},
                    custody=Custody(
                        commissioned_by="agent:antigravity",
                        delegation_chain=("agent:antigravity", "human:pa:308a75"),
                        executed_by="human:pa:308a75",
                    ),
                ),
                UrtEventRecord(
                    event_id="evt-t3",
                    kind="log",
                    source="cotutorial",
                    urt=UrtTime(at_us=1_700_000_000_004_000),
                    uri=OperationUri.parse("shell://local/exec"),
                    status="deployed",
                    sensitivity="restricted",
                    run_id=run_id,
                    causation_id="evt-t2",
                    actor="executor:cotutorial-shell",
                    owner_principal="heyasa",
                    metadata={"step_id": "step-8", "receipt_id": "rcpt_tm_1234"},
                    custody=Custody(
                        commissioned_by="agent:antigravity",
                        delegation_chain=("agent:antigravity", "human:pa:308a75"),
                        executed_by="executor:cotutorial-shell",
                    ),
                ),
                UrtEventRecord(
                    event_id="evt-t4",
                    kind="log",
                    source="cotutorial",
                    urt=UrtTime(at_us=1_700_000_000_005_000),
                    uri=OperationUri.parse("proc://cotutorial/verify/run_hil_demo_1/step-8"),
                    status="succeeded",
                    stage="verified",
                    sensitivity="restricted",
                    run_id=run_id,
                    causation_id="evt-t3",
                    actor="verifier:cotutorial-probe",
                    owner_principal="heyasa",
                    metadata={"step_id": "step-8"},
                ),
            ]
        )

        tl = store.hil_timeline(run_id, ctx)
        assert tl["schema"] == "uritime.urtlog.hil-timeline/v1"
        assert tl["deployed"] is True
        assert tl["verified"] is True
        assert tl["awaiting_human"] is False
        assert tl["event_count"] == 5
        assert tl["actors_observed"] == [
            "agent:antigravity",
            "service:cotutorial",
            "human:pa:308a75",
            "executor:cotutorial-shell",
            "verifier:cotutorial-probe",
        ]
        assert tl["events"][2]["receipt_id"] == "rcpt_tm_1234"
        assert tl["events"][3]["status"] == "deployed"

        # Non-admin/non-owner principal receives ACL-redacted projections (no raw metadata/URI leakage).
        hidden = store.hil_timeline(run_id, isolated)
        assert hidden["event_count"] == 5
        assert all(ev["receipt_id"] is None and ev["request_id"] is None for ev in hidden["events"])
        assert all(ev["uri"] != "shell://local/exec" for ev in hidden["events"])

        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault", policy=store.policy), registry)
        srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ctx)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/hil-timeline?run_id={run_id}", timeout=5) as resp:
                assert resp.status == 200
                body = json.loads(resp.read().decode("utf-8"))
            assert body["deployed"] is True
            assert body["actors_observed"] == tl["actors_observed"]

            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/hil-timeline", timeout=5)
            assert exc_info.value.code == 400
        finally:
            srv.shutdown()
            srv.server_close()
