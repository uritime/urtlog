"""Unit tests for decomposed UrtLogStore._query_scan filter and pagination helpers."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

from urtlog import AccessContext, Custody, DataRef, OperationUri, UrtEventRecord, UrtLogStore, UrtTime


def _seed_store(tmp_path: Path) -> UrtLogStore:
    store = UrtLogStore(tmp_path / "store")
    records = [
        UrtEventRecord(
            event_id=f"ev-scan-{idx}",
            kind="log",
            source="shs" if idx % 2 == 0 else "willman",
            urt=UrtTime(at_us=1_700_000_000_000_000 + idx * 1000),
            uri=OperationUri.parse(f"proc://scan/svc/act{idx}"),
            inputs=(DataRef(urn=f"urn:uritime:in:{idx}", role="in", sensitivity="internal"),),
            outputs=(DataRef(urn=f"urn:uritime:out:{idx}", role="out", sensitivity="internal"),),
            status="succeeded" if idx < 4 else "planned",
            repository="uritime/urtlog",
            actor="svc:tester",
            owner_principal="heyasa",
            run_id=f"run-{idx}",
            call_path=f"/run-{idx}/step",
            summary=f"alpha marker item-{idx}" if idx in (1, 2, 3) else f"beta item-{idx}",
            custody=Custody(commissioned_by="agent:a", executed_by="agent:b"),
        )
        for idx in range(5)
    ]
    for rec in records:
        store.append(rec)
    return store


def test_query_scan_scalar_and_join_filters(tmp_path: Path) -> None:
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    with closing(_seed_store(tmp_path)) as store:
        by_scalar, cursor = store._query_scan(
            ctx,
            {
                "kind": "log",
                "uri_scheme": "PROC",
                "op_prefix": "op/proc/scan/",
                "outcomes_only": True,
                "since_us": 1_700_000_000_001_000,
                "until_us": 1_700_000_000_003_000,
            },
            limit=10,
            order_asc=True,
            after=None,
        )
        assert cursor is None
        assert [item["event_id"] for item in by_scalar] == ["ev-scan-1", "ev-scan-2", "ev-scan-3"]

        by_join, _ = store._query_scan(
            ctx,
            {
                "input_urn": "urn:uritime:in:2",
                "output_urn": "urn:uritime:out:2",
                "res_prefix": "res/uritime/out/",
                "text_query": "alpha",
            },
            limit=10,
            order_asc=False,
            after=None,
        )
        assert [item["event_id"] for item in by_join] == ["ev-scan-2"]


def test_query_scan_keyset_pagination_order_asc_and_desc(tmp_path: Path) -> None:
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    with closing(_seed_store(tmp_path)) as store:
        p1, cur1 = store._query_scan(ctx, {"kind": "log"}, limit=2, order_asc=True, after=None)
        assert [item["event_id"] for item in p1] == ["ev-scan-0", "ev-scan-1"]
        assert cur1 is not None

        p2, cur2 = store._query_scan(ctx, {"kind": "log"}, limit=2, order_asc=True, after=cur1)
        assert [item["event_id"] for item in p2] == ["ev-scan-2", "ev-scan-3"]
        assert cur2 is not None

        p3, cur3 = store._query_scan(ctx, {"kind": "log"}, limit=2, order_asc=True, after=cur2)
        assert [item["event_id"] for item in p3] == ["ev-scan-4"]
        assert cur3 is None

        desc, desc_cur = store._query_scan(ctx, {"kind": "log"}, limit=2, order_asc=False, after=None)
        assert [item["event_id"] for item in desc] == ["ev-scan-4", "ev-scan-3"]
        assert desc_cur is not None
