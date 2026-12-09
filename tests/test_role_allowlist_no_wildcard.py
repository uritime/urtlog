"""A role allowlist may not contain the wildcard role.

`_authorize_local` and `CapabilityGrant.permits_caller` both treated `"*"` in an allowlist
as "every role passes", which is authorization nobody wrote. The autonomy profile states
`forbidWildcardRoles` and `requireExplicitRoleAllowlist`, so a wildcard is refused where the
allowlist is declared rather than honoured at evaluation time.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import AccessContext, CapabilityGrant, UriBus, UriBusAuthError, UriBusError, UrtLogStore

URI = "proc://uribus/demo/allowlist"


def _ctx(roles: frozenset[str]) -> AccessContext:
    return AccessContext(principal="caller", roles=roles, groups=frozenset(), max_sensitivity="internal")


def _grant(**overrides: object) -> CapabilityGrant:
    fields: dict[str, object] = {
        "grant_id": "grant-1",
        "subject_kind": "code_service",
        "uri_pattern": URI,
        "allowed_roles": frozenset({"ops"}),
    }
    fields.update(overrides)
    return CapabilityGrant(**fields)  # type: ignore[arg-type]


def test_register_handler_refuses_a_wildcard_role(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        with pytest.raises(UriBusError) as refusal:
            bus.register_handler(URI, lambda _a, _e: {"ok": True}, allowed_roles=("ops", "*"))
        registered = bus.status()["handlers"]

    assert refusal.value.code == "WILDCARD_ROLE_FORBIDDEN"
    assert registered == [], "a refused registration must not leave a handler behind"


def test_capability_grant_refuses_a_wildcard_role() -> None:
    with pytest.raises(ValueError, match="wildcard role"):
        _grant(allowed_roles=frozenset({"*"}))


def test_explicit_roles_keep_authorizing_and_refusing(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        bus.register_handler(URI, lambda _a, _e: {"ok": True}, allowed_roles=("ops",))
        allowed = bus.call(URI, {}, actor="ops-user", roles=("ops",))
        with pytest.raises(UriBusAuthError) as refusal:
            bus.call(URI, {}, actor="viewer", roles=("viewer",))

    assert allowed["result"] == {"ok": True}
    assert refusal.value.code == "FORBIDDEN"


def test_grant_with_explicit_roles_permits_owner_and_matching_role_only() -> None:
    grant = _grant()
    assert grant.permits_caller(_ctx(frozenset({"ops"}))) is True
    assert grant.permits_caller(_ctx(frozenset({"viewer"}))) is False
    assert grant.permits_caller(_ctx(frozenset()), owner_principal="caller") is True
    assert grant.permits_caller(_ctx(frozenset({"viewer"})), owner_principal="someone-else") is False
