from __future__ import annotations

from pathlib import Path
import pytest

from urtlog.registry import RegistryEntry, UnifiedRegistry
from urtlog.security import AccessContext
from urtlog.server import UrtServiceFacade
from urtlog.store import UrtLogStore


def _make_facade(tmp_path: Path) -> tuple[UrtServiceFacade, AccessContext]:
    store = UrtLogStore(tmp_path / "urilog.sqlite3")
    registry = UnifiedRegistry(tmp_path / "registry.sqlite3")
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    registry.upsert(
        RegistryEntry(
            entry_id="test:avail-canon",
            kind="url",
            address="http://127.0.0.1:11437",
            owner="heyasa/heyasa",
            system="heyasa-mesh",
            description="Available canonical entry",
            effects=("read",),
            available=True,
            canonical=True,
        )
    )
    registry.upsert(
        RegistryEntry(
            entry_id="test:unavail-noncanon",
            kind="uri",
            address="audio://127.0.0.1/sink/test",
            owner="heyasa/heyasa",
            system="heyasa-mesh",
            description="Unavailable non-canonical entry",
            effects=("read",),
            available=False,
            canonical=False,
        )
    )
    return UrtServiceFacade(store=store, registry=registry, vault=None), ctx  # type: ignore[arg-type]


@pytest.mark.parametrize("raw", ["0", "false", "FALSE", "no", "off", "", False])
def test_registry_search_falsy_only_available_returns_all(tmp_path: Path, raw: object) -> None:
    facade, ctx = _make_facade(tmp_path)
    res = facade.registry_search(ctx, {"only_available": raw})
    assert res["count"] == 2


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "on", True])
def test_registry_search_truthy_only_available_filters(tmp_path: Path, raw: object) -> None:
    facade, ctx = _make_facade(tmp_path)
    res = facade.registry_search(ctx, {"only_available": raw})
    assert res["count"] == 1
    assert res["items"][0]["entry_id"] == "test:avail-canon"


def test_registry_search_available_only_alias(tmp_path: Path) -> None:
    facade, ctx = _make_facade(tmp_path)
    res = facade.registry_search(ctx, {"available_only": "1"})
    assert res["count"] == 1
    assert res["items"][0]["entry_id"] == "test:avail-canon"


def test_registry_search_only_canonical_string_parsing(tmp_path: Path) -> None:
    facade, ctx = _make_facade(tmp_path)
    assert facade.registry_search(ctx, {"only_canonical": "false"})["count"] == 2
    res = facade.registry_search(ctx, {"only_canonical": "true"})
    assert res["count"] == 1
    assert res["items"][0]["entry_id"] == "test:avail-canon"


def test_registry_search_rejects_invalid_bool_value(tmp_path: Path) -> None:
    facade, ctx = _make_facade(tmp_path)
    with pytest.raises(ValueError, match="invalid boolean query value"):
        facade.registry_search(ctx, {"only_available": "maybe"})
