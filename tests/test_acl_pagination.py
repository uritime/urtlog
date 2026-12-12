"""BUS-03: ACL filtering happens before the limit, and pages resume through a bound cursor.

Before the change `UrtLogStore.query` applied `LIMIT` in SQL and dropped invisible rows
afterwards, so a caller whose newest rows were all invisible got an empty page even though
visible records existed further back. `UnifiedRegistry.search` had the same shape.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import (
    AccessContext,
    AclRule,
    DataRef,
    OperationUri,
    RegistryEntry,
    SecurityPolicy,
    UnifiedRegistry,
    UrtEventRecord,
    UrtLogStore,
    UrtTime,
)
from urtlog.page_cursor import CursorError

OWNER = AccessContext(principal="tom", roles=frozenset({"admin"}), max_sensitivity="secret")
ASSISTANT = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
OTHER = AccessContext(principal="guest", roles=frozenset({"assistant"}), max_sensitivity="internal")
BASE_US = 1_797_000_000_000_000

POLICY = SecurityPolicy(rules=(AclRule(
    target="uri", pattern="proc://billing/*", allowed_principals=frozenset({"tom"}),
    min_sensitivity="restricted", on_deny="drop"),))


def _event(index: int, *, hidden: bool) -> UrtEventRecord:
    uri = "proc://billing/invoice/charge" if hidden else "proc://demo/job/run"
    return UrtEventRecord(
        event_id=f"evt-{index:04d}", kind="log", source="test",
        urt=UrtTime(at_us=BASE_US + index * 1_000_000), uri=OperationUri.parse(uri),
        inputs=(), outputs=(DataRef(urn=f"urn:test:out:{index}", sensitivity="internal"),),
        status="succeeded", sensitivity="internal", owner_principal="tom", summary=f"event {index}")


@pytest.fixture
def store(tmp_path: Path):
    # 40 visible events, then the 300 newest events are invisible to the assistant.
    events = [_event(i, hidden=False) for i in range(40)] + [_event(i, hidden=True) for i in range(40, 340)]
    with UrtLogStore(tmp_path / "store", policy=POLICY) as opened:
        assert opened.append_many(events) == len(events)
        yield opened


def _ids(rows):
    return [row["event_id"] for row in rows]


def test_invisible_newest_rows_do_not_consume_the_limit(store) -> None:
    rows = store.query(ASSISTANT, limit=5)
    assert _ids(rows) == [f"evt-{i:04d}" for i in (39, 38, 37, 36, 35)]
    assert len(store.query(OWNER, limit=5)) == 5


def test_pages_cover_every_visible_record_exactly_once(store) -> None:
    seen, cursor, pages = [], None, 0
    while True:
        page = store.query_page(ASSISTANT, cursor=cursor, limit=7)
        seen += _ids(page["items"])
        pages += 1
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == [f"evt-{i:04d}" for i in range(39, -1, -1)]
    assert pages == 6
    assert all("billing" not in token for token in seen)


def test_ascending_pages_and_exhausted_listing(store) -> None:
    first = store.query_page(ASSISTANT, limit=30, order_asc=True)
    second = store.query_page(ASSISTANT, cursor=first["next_cursor"], limit=30, order_asc=True)
    assert _ids(first["items"]) + _ids(second["items"]) == [f"evt-{i:04d}" for i in range(40)]
    assert second["next_cursor"] is None


def test_cursor_is_bound_to_query_order_and_caller(store) -> None:
    cursor = store.query_page(ASSISTANT, limit=5)["next_cursor"]
    assert cursor
    with pytest.raises(CursorError, match="another query"):
        store.query_page(ASSISTANT, cursor=cursor, limit=5, source="other")
    with pytest.raises(CursorError, match="another query"):
        store.query_page(ASSISTANT, cursor=cursor, limit=5, order_asc=True)
    with pytest.raises(CursorError, match="another caller"):
        store.query_page(OTHER, cursor=cursor, limit=5)
    with pytest.raises(CursorError):
        store.query_page(ASSISTANT, cursor=cursor[:-4] + "AAAA", limit=5)
    with pytest.raises(TypeError, match="unknown query filters"):
        store.query_page(ASSISTANT, limit=5, no_such_filter="x")


def test_cursor_does_not_reveal_invisible_positions(store) -> None:
    import base64
    import json

    cursor = store.query_page(ASSISTANT, limit=5)["next_cursor"]
    body = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    # The position is the last returned visible record (index 35), never a hidden newer one.
    assert body["k"][0] == BASE_US + 35 * 1_000_000


def test_registry_pages_skip_entries_above_clearance(tmp_path: Path) -> None:
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        for i in range(30):
            sensitivity = "secret" if i % 3 else "internal"
            reg.upsert(RegistryEntry(entry_id=f"svc.{i:02d}", kind="url", address=f"https://svc{i:02d}.example/v1",
                                     system="demo", description="demo entry", sensitivity=sensitivity))
        assert len(reg.search(ASSISTANT, limit=4)) == 4
        seen, cursor = [], None
        while True:
            page = reg.search_page(ASSISTANT, cursor=cursor, limit=3)
            seen += [row["address"] for row in page["items"]]
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert sorted(seen) == [f"https://svc{i:02d}.example/v1" for i in range(0, 30, 3)]
        assert len(seen) == len(set(seen))
        cursor = reg.search_page(ASSISTANT, limit=3)["next_cursor"]
        with pytest.raises(CursorError):
            reg.search_page(ASSISTANT, cursor=cursor, limit=3, kind="uri")
