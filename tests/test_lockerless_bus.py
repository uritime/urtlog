"""proc://lockerless/* registration on UriBus is gated on LOCKERLESS_TOKEN and the lockerless package."""

from __future__ import annotations

import sys
import types
import unittest
from typing import Any

from urtlog.server import register_lockerless_bus_handlers


class _Bus:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def register_handler(self, pattern: str, fn: Any, **options: Any) -> None:
        self.calls.append((pattern, options))


class LockerlessBusRegistrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = {name: sys.modules.get(name) for name in ("lockerless", "lockerless.client", "lockerless.uribus")}

    def tearDown(self) -> None:
        for name, module in self.saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module

    def _fake_package(self, seen: dict[str, Any]) -> None:
        client_mod = types.ModuleType("lockerless.client")
        uribus_mod = types.ModuleType("lockerless.uribus")

        class Client:
            def __init__(self, base_url: str | None, token: str) -> None:
                seen["client"] = (base_url, token)

        def register_lockerless_handlers(bus: Any, client: Any) -> list[str]:
            bus.register_handler("proc://lockerless/leases/issue", lambda a, e: {}, sensitivity="secret")
            return ["proc://lockerless/leases/issue"]

        client_mod.Client = Client
        uribus_mod.register_lockerless_handlers = register_lockerless_handlers
        sys.modules.update({"lockerless": types.ModuleType("lockerless"), "lockerless.client": client_mod,
                            "lockerless.uribus": uribus_mod})

    def test_without_token_nothing_is_registered(self) -> None:
        bus = _Bus()
        self.assertEqual(register_lockerless_bus_handlers(bus, {}), [])
        self.assertEqual(bus.calls, [])

    def test_token_without_package_is_a_noop(self) -> None:
        for name in ("lockerless", "lockerless.client", "lockerless.uribus"):
            sys.modules[name] = None  # type: ignore[assignment]  # makes the import fail
        bus = _Bus()
        self.assertEqual(register_lockerless_bus_handlers(bus, {"LOCKERLESS_TOKEN": "lk_svc_x"}), [])
        self.assertEqual(bus.calls, [])

    def test_token_registers_contract_handlers(self) -> None:
        seen: dict[str, Any] = {}
        self._fake_package(seen)
        bus = _Bus()
        uris = register_lockerless_bus_handlers(bus, {"LOCKERLESS_TOKEN": " lk_svc_x ", "LOCKERLESS_URL": "https://lockerless.test"})
        self.assertEqual(uris, ["proc://lockerless/leases/issue"])
        self.assertEqual(seen["client"], ("https://lockerless.test", "lk_svc_x"))
        self.assertEqual(bus.calls[0][1]["sensitivity"], "secret")


if __name__ == "__main__":
    unittest.main()
