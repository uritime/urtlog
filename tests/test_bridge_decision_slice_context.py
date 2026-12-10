"""The advisory decision slice must take its access context from the caller.

`fetch_decision_slice` used to build a fixed context (role `assistant`, group `ops`,
clearance `internal`) around a caller-supplied `principal`. A principal is a label, not an
identity, so anybody could name themselves into an `ops`-visible slice. The context is now
explicit; these tests pin the plumbing and the compatibility default.
"""
from __future__ import annotations

import pytest

from urtlog import bridge_kernel as bk
from urtlog.security import SENSITIVITY_RANK


class _CapturingRegistry:
    def __init__(self, captured: dict[str, object]) -> None:
        self._captured = captured

    def search(self, ctx, **kwargs):
        self._captured["ctx"] = ctx
        self._captured["kwargs"] = kwargs
        return []


def _install_fake_client(monkeypatch: pytest.MonkeyPatch, captured: dict[str, object]) -> None:
    import urtlog.sdk as sdk

    class _FakeClient:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

        @property
        def registry(self) -> _CapturingRegistry:
            return _CapturingRegistry(captured)

    monkeypatch.setattr(sdk, "UrtClient", _FakeClient)


def _fetch(monkeypatch: pytest.MonkeyPatch, tmp_path, **overrides: object) -> dict[str, object]:
    captured: dict[str, object] = {}
    _install_fake_client(monkeypatch, captured)
    kwargs: dict[str, object] = {"source": "test", "repository": "test/test", "state_dir": tmp_path}
    kwargs.update(overrides)
    assert bk.fetch_decision_slice(**kwargs) is not None
    return captured


def test_default_context_keeps_the_historical_advisory_identity(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    captured = _fetch(monkeypatch, tmp_path)
    ctx = captured["ctx"]
    assert ctx.principal == "heyasa"
    assert ctx.roles == frozenset({"assistant"})
    assert ctx.groups == frozenset({"ops"})
    assert ctx.clearance_rank == SENSITIVITY_RANK["internal"]


def test_principal_alone_does_not_grant_group_membership(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    captured = _fetch(monkeypatch, tmp_path, principal="intruder", groups=(), roles=())
    ctx = captured["ctx"]
    assert ctx.principal == "intruder"
    assert ctx.groups == frozenset(), "naming a principal must not imply a group"
    assert ctx.roles == frozenset()


def test_caller_can_lower_the_clearance(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    captured = _fetch(monkeypatch, tmp_path, max_sensitivity="public")
    assert captured["ctx"].clearance_rank == SENSITIVITY_RANK["public"]


def test_narrow_context_still_reaches_the_registry_query(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    captured = _fetch(monkeypatch, tmp_path, text="orders", limit=5, groups=("ops",))
    assert captured["kwargs"]["text"] == "orders"
    assert captured["kwargs"]["limit"] == 5
