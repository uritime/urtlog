"""BUS-01: public, atomic UriBus handler registration with collision rejection.

Callers read the registry through `handler_patterns`, `handlers`,
`resolve_handler` and `authorize_handler_roles`; nothing outside
`urtlog/uribus.py` reaches into `_handlers` or `_match_handler`.
"""

from __future__ import annotations

import dataclasses
import json
import re
import threading
from contextlib import closing
from pathlib import Path

import pytest

from urtlog.store import UrtLogStore
from urtlog.uribus import HandlerInfo, UriBus, UriBusAuthError, UriBusConflictError

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_ACCESS = re.compile(r"\._handlers\b|\._match_handler\(")
# Owned by concurrent ticket-196 (same file); migrate when it lands.
KNOWN_PRIVATE_TEST_ACCESS = {"tests/test_uribus_autonomy_diagnostics.py"}


@pytest.fixture()
def bus(tmp_path: Path):
    with closing(UrtLogStore(tmp_path / "urilog.sqlite3")) as store:
        bus = UriBus(store, node_id="bus-01", register_builtins=False)
        yield bus
        bus.close()


def _echo(tag: str):
    def handler(arguments, envelope):
        return {"served_by": tag}
    return handler


def test_concurrent_registration_of_one_pattern_has_exactly_one_winner(bus: UriBus) -> None:
    contenders = 32
    barrier = threading.Barrier(contenders)
    winners: list[str] = []
    conflicts: list[str] = []
    errors: list[BaseException] = []

    def register(tag: str) -> None:
        barrier.wait()
        try:
            bus.register_handler("proc://bus01/race/run", _echo(tag))
            winners.append(tag)
        except UriBusConflictError as error:
            conflicts.append(error.code)
        except Exception as error:  # noqa: BLE001 - any thread error is asserted below
            errors.append(error)

    threads = [threading.Thread(target=register, args=(f"t{index}",)) for index in range(contenders)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(winners) == 1
    assert conflicts == ["HANDLER_EXISTS"] * (contenders - 1)
    assert bus.handler_patterns() == ("proc://bus01/race/run",)
    out = bus.call("proc://bus01/race/run", {}, actor="tester")
    assert winners[0] in json.dumps(out), "the registered winner serves the route"


def test_concurrent_registration_of_distinct_patterns_loses_none(bus: UriBus) -> None:
    patterns = [f"proc://bus01/many/op{index}" for index in range(64)]
    barrier = threading.Barrier(len(patterns))

    def register(pattern: str) -> None:
        barrier.wait()
        bus.register_handler(pattern, _echo(pattern))

    threads = [threading.Thread(target=register, args=(pattern,)) for pattern in patterns]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert bus.handler_patterns() == tuple(sorted(patterns))


def test_duplicate_registration_cannot_shadow_the_original(bus: UriBus) -> None:
    bus.register_handler("proc://bus01/owner/run", _echo("original"), allowed_roles=("ops",))
    with pytest.raises(UriBusConflictError) as raised:
        bus.register_handler("proc://bus01/owner/run", _echo("intruder"), allowed_roles=("viewer",))
    assert raised.value.code == "HANDLER_EXISTS"
    info = bus.resolve_handler("proc://bus01/owner/run")
    assert info is not None and info.roles == frozenset({"ops"})
    out = bus.call("proc://bus01/owner/run", {}, actor="ops-bot", roles=("ops",))
    assert "original" in json.dumps(out) and "intruder" not in json.dumps(out)


def test_handler_info_is_an_immutable_view_without_the_callable(bus: UriBus) -> None:
    bus.register_handler("proc://bus01/view/run", _echo("v"), allowed_roles=("ops",), sensitivity="restricted",
                         concurrent_io=True)
    (info,) = bus.handlers()
    assert isinstance(info, HandlerInfo)
    assert {field.name for field in dataclasses.fields(info)} == {
        "pattern", "roles", "sensitivity", "placement_mode", "store_result_in_vault", "concurrent_io", "revision"}
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.roles = None  # type: ignore[misc]
    assert info.to_dict() == {"pattern": "proc://bus01/view/run", "roles": ["ops"], "sensitivity": "restricted",
                              "placement_mode": "any", "store_result_in_vault": False, "concurrent_io": True,
                              "revision": None}


def test_snapshots_do_not_follow_later_registrations(bus: UriBus) -> None:
    bus.register_handler("proc://bus01/snap/a", _echo("a"))
    snapshot = bus.handlers()
    bus.register_handler("proc://bus01/snap/b", _echo("b"), concurrent_io=True)
    assert [info.pattern for info in snapshot] == ["proc://bus01/snap/a"]
    assert [info.pattern for info in bus.handlers(concurrent_io=True)] == ["proc://bus01/snap/b"]
    assert [info.pattern for info in bus.handlers(concurrent_io=False)] == ["proc://bus01/snap/a"]
    assert bus.status()["handlers"] == list(bus.handler_patterns())


@pytest.mark.parametrize(("roles", "allowed"), [
    (("ops",), True),
    (("viewer",), False),
    (("system",), True),
    ((), False),
])
def test_role_preflight_matches_dispatch(bus: UriBus, roles: tuple[str, ...], allowed: bool) -> None:
    bus.register_handler("proc://bus01/auth/run", _echo("auth"), allowed_roles=("ops",))
    if allowed:
        assert bus.authorize_handler_roles("proc://bus01/auth/run", roles).pattern == "proc://bus01/auth/run"
        bus.call("proc://bus01/auth/run", {}, actor="a", roles=roles)
    else:
        with pytest.raises(UriBusAuthError):
            bus.authorize_handler_roles("proc://bus01/auth/run", roles)
        with pytest.raises(UriBusAuthError):
            bus.call("proc://bus01/auth/run", {}, actor="a", roles=roles)
    assert bus.authorize_handler_roles("proc://bus01/unknown/run", roles) is None


def test_no_private_registry_access_outside_the_bus() -> None:
    offenders = set()
    for path in [*sorted((ROOT / "src").rglob("*.py")), *sorted((ROOT / "tests").glob("*.py"))]:
        relative = path.relative_to(ROOT).as_posix()
        if relative in {"src/urtlog/uribus.py", "tests/test_uribus_handler_registry.py"}:
            continue
        if PRIVATE_ACCESS.search(path.read_text(encoding="utf-8")):
            offenders.add(relative)
    assert not {path for path in offenders if path.startswith("src/")}, offenders
    assert offenders <= KNOWN_PRIVATE_TEST_ACCESS, offenders
