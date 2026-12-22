"""Unified UriBus: governed process bus combining URT PLAN->LOG, 9-lane routing, signatures, and transport."""
from __future__ import annotations

import base64, hashlib, hmac, ipaddress, json, threading, time, uuid
from collections import OrderedDict
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .adapters import PolyglotUriCatalog
from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime
from .mesh_comm import CommandEnvelope, LanePriority, PayloadTooLargeError, PriorityLaneQueue, TelemetryWindow, enforce_inline_payload_limit, poa_bus_subject, urt_bus_subject
from .security import AccessContext, UrnVault
from .store import UrtLogStore
from .uribus_idempotency import UriBusIdempotency, _legacy_claim

URIBUS_SCHEMA = "uritime.uribus/v1"


@dataclass(frozen=True)
class HandlerInfo:
    """Public, immutable view of one registered handler (BUS-01).

    It carries the routing and authorization facts callers need and never the
    handler callable, so code outside the bus cannot invoke or replace a handler
    by reaching into the registry.
    """

    pattern: str
    roles: frozenset[str] | None
    sensitivity: str
    placement_mode: str
    store_result_in_vault: bool
    concurrent_io: bool
    revision: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"pattern": self.pattern, "roles": None if self.roles is None else sorted(self.roles),
                "sensitivity": self.sensitivity, "placement_mode": self.placement_mode,
                "store_result_in_vault": self.store_result_in_vault, "concurrent_io": self.concurrent_io,
                "revision": self.revision}


def _roles_allow(allowed: frozenset[str] | None, roles: Iterable[str]) -> bool:
    role_set = set(roles)
    return allowed is None or "*" in allowed or "system" in role_set or bool(allowed & role_set)


class UriBusError(RuntimeError):
    """Structured fail-closed bus error aligned with EventOps & URTLog contracts."""
    default_http = 400
    def __init__(self, code: str, message: str, *, status_http: int | None = None, retryable: bool = False) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.retryable = code, message, bool(retryable)
        self.status_http = int(self.default_http if status_http is None else status_http)
    def as_dict(self) -> dict[str, Any]: return {"code": self.code, "message": self.message, "retryable": self.retryable}

class UriBusAuthError(UriBusError): default_http = 403
class UriBusConflictError(UriBusError): default_http = 409
class UriBusPlacementError(UriBusError): default_http = 422

class UriBusNotFoundError(UriBusError):
    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(code, message, status_http=503 if retryable else 404, retryable=retryable)


def _replayed_typed_error(receipt: dict[str, Any]) -> UriBusError | None:
    error = receipt.get("error")
    if receipt.get("ok") is not False or not isinstance(error, dict):
        return None
    code, message = error.get("code"), error.get("message")
    if not isinstance(code, str) or not code or not isinstance(message, str):
        return None
    retryable = error.get("retryable") is True
    status = error.get("status_http")
    if type(status) is not int or not 400 <= status <= 599:
        # These legacy outcomes were returned as structured receipts.
        if code in {"EXECUTION_ERROR", "RECONCILE_FAILED"}:
            return None
        status = {"FORBIDDEN": 403, "NO_HANDLER": 503 if retryable else 404}.get(code, 500)
    return UriBusError(code, message, status_http=status, retryable=retryable)


def canonical_bus_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")

def _now_us() -> int: return int(datetime.now(timezone.utc).timestamp() * 1_000_000)

def subject_matches(subject: str, pattern: str) -> bool:
    """Match dot-delimited bus subject (`poa.t...`) against NATS `*` / `>` wildcards."""
    if not subject or not pattern: return False
    if pattern == ">": return True
    s_toks, p_toks = subject.split("."), pattern.split(".")
    for idx, tok in enumerate(p_toks):
        if tok == ">": return idx == len(p_toks) - 1 and len(s_toks) > idx
        if idx >= len(s_toks) or (tok != "*" and tok != s_toks[idx]): return False
    return len(p_toks) == len(s_toks)

def uri_matches(uri_raw: str, patterns: Iterable[str]) -> bool:
    return any(p == "*" or fnmatchcase(uri_raw, p) for p in patterns)

def _ed25519_pair(seed: bytes | None = None):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError as exc:  # pragma: no cover - optional extra
        raise UriBusError("ED25519_UNAVAILABLE", "cryptography package required for ed25519") from exc
    priv = Ed25519PrivateKey.from_private_bytes(seed) if seed is not None else Ed25519PrivateKey.generate()
    return priv, base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")


class UriBusSigner:
    """Envelope signer supporting zero-dep `hmac-sha256` and optional `ed25519`."""
    def __init__(self, node_id: str, secret_or_seed: bytes | str, *, alg: str = "hmac-sha256") -> None:
        self.node_id, self.alg = node_id, alg.lower()
        raw = secret_or_seed.encode("utf-8") if isinstance(secret_or_seed, str) else bytes(secret_or_seed)
        if self.alg == "hmac-sha256": self._secret, self.verifier = raw, base64.b64encode(raw).decode("ascii")
        elif self.alg == "ed25519": self._priv, self.verifier = _ed25519_pair(raw if len(raw) == 32 else hashlib.sha256(raw).digest())
        else: raise ValueError(f"unsupported signature algorithm: {alg}")
    @classmethod
    def generate_ed25519(cls, node_id: str) -> "UriBusSigner":
        priv, _ = _ed25519_pair()
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
        return cls(node_id, priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), alg="ed25519")
    def rotate(self, new_secret_or_seed: bytes | str) -> tuple[str, str]:
        old, nxt = self.verifier, UriBusSigner(self.node_id, new_secret_or_seed, alg=self.alg)
        self.verifier = nxt.verifier
        if self.alg == "hmac-sha256": self._secret = nxt._secret
        else: self._priv = nxt._priv
        return self.verifier, old
    def sign(self, body: dict[str, Any], *, now_s: float | None = None, nonce: str | None = None) -> dict[str, Any]:
        ts = float(time.time() if now_s is None else now_s)
        hdr = {"node": self.node_id, "ts": ts, "nonce": nonce or uuid.uuid4().hex, "alg": self.alg}
        msg = canonical_bus_bytes({"body": body, "sig": hdr})
        raw = hmac.new(self._secret, msg, hashlib.sha256).digest() if self.alg == "hmac-sha256" else self._priv.sign(msg)
        return {"body": body, "sig": {**hdr, "value": base64.b64encode(raw).decode("ascii")}}


class UriBusTrustStore:
    """Node trust registry with bounded nonce replay cache, clock skew check, and key-rotation grace window."""
    def __init__(self, *, max_skew_s: float = 30.0, max_nonces: int = 10_000) -> None:
        self.max_skew_s, self.max_nonces = float(max_skew_s), max(16, int(max_nonces))
        self._nodes, self._nonces, self._lock = {}, OrderedDict(), threading.RLock()
    def _norm_verifier(self, verifier: str | bytes, alg: str) -> str:
        return (verifier.decode("ascii") if alg == "ed25519" else base64.b64encode(verifier).decode("ascii")) if isinstance(verifier, bytes) else verifier
    def enroll(self, node_id: str, verifier: str | bytes, *, alg: str = "hmac-sha256", roles: Iterable[str] = ("node",), active: bool = True) -> None:
        a = alg.lower()
        with self._lock:
            self._nodes[node_id] = {"alg": a, "verifier": self._norm_verifier(verifier, a), "previous_verifier": None, "grace_until_s": 0.0, "roles": frozenset(roles), "active": bool(active)}
    def rotate(self, node_id: str, new_verifier: str | bytes, *, grace_s: float = 300.0, now_s: float | None = None) -> None:
        with self._lock:
            entry = self._nodes.get(node_id)
            if not entry: raise UriBusNotFoundError("MESH_UNTRUSTED", f"unknown node {node_id}")
            cur_ts = time.time() if now_s is None else float(now_s)
            entry["previous_verifier"] = entry["verifier"] if grace_s > 0 else None
            entry["grace_until_s"] = cur_ts + float(grace_s) if grace_s > 0 else 0.0
            entry["verifier"] = self._norm_verifier(new_verifier, entry["alg"])
    def revoke(self, node_id: str) -> None:
        with self._lock:
            if node_id in self._nodes: self._nodes[node_id].update({"active": False, "previous_verifier": None})
    def _verify_sig(self, alg: str, verifier_b64: str, msg: bytes, sig_b64: str) -> bool:
        try:
            raw_sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            key_bytes = base64.b64decode(verifier_b64.encode("ascii"), validate=True)
            if alg == "hmac-sha256": return hmac.compare_digest(hmac.new(key_bytes, msg, hashlib.sha256).digest(), raw_sig)
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(key_bytes).verify(raw_sig, msg)
            return True
        except Exception: return False  # noqa: BLE001
    def verify(self, envelope: dict[str, Any], *, now_s: float | None = None) -> str:
        sig = envelope.get("sig") if isinstance(envelope, dict) else None
        if not isinstance(sig, dict) or "body" not in envelope: raise UriBusAuthError("MESH_MALFORMED", "missing signed body/sig", status_http=400)
        node_id, alg, nonce, val, ts = str(sig.get("node") or ""), str(sig.get("alg") or "").lower(), str(sig.get("nonce") or ""), str(sig.get("value") or ""), sig.get("ts")
        if not node_id or not nonce or not val or not isinstance(ts, (int, float)) or isinstance(ts, bool):
            raise UriBusAuthError("MESH_MALFORMED", "incomplete signature header", status_http=400)
        with self._lock:
            entry = self._nodes.get(node_id)
            if not entry or not entry["active"]: raise UriBusAuthError("MESH_UNTRUSTED", f"node {node_id} not trusted or revoked", status_http=401)
            if entry["alg"] != alg: raise UriBusAuthError("MESH_BAD_SIGNATURE", f"algorithm mismatch for {node_id}", status_http=401)
            cur_ts = time.time() if now_s is None else float(now_s)
            nonce_cutoff = cur_ts - (2.0 * self.max_skew_s)
            while self._nonces and next(iter(self._nonces.values())) < nonce_cutoff:
                self._nonces.popitem(last=False)
            if abs(cur_ts - float(ts)) > self.max_skew_s: raise UriBusAuthError("MESH_STALE", f"clock skew exceeds {self.max_skew_s}s", status_http=401)
            if (node_id, nonce) in self._nonces: raise UriBusAuthError("MESH_REPLAY", f"duplicate nonce for {node_id}", status_http=401)
            msg = canonical_bus_bytes({"body": envelope["body"], "sig": {"node": node_id, "ts": ts, "nonce": nonce, "alg": alg}})
            valid = self._verify_sig(alg, entry["verifier"], msg, val) or (bool(entry["previous_verifier"]) and cur_ts <= entry["grace_until_s"] and self._verify_sig(alg, entry["previous_verifier"], msg, val))
            if not valid: raise UriBusAuthError("MESH_BAD_SIGNATURE", f"invalid signature from {node_id}", status_http=401)
            self._nonces[(node_id, nonce)] = cur_ts
            while len(self._nonces) > self.max_nonces: self._nonces.popitem(last=False)
            return node_id
    def assert_roles(self, node_id: str, claimed_roles: Iterable[str]) -> None:
        claimed = [r for r in claimed_roles if r]
        if not claimed: return
        with self._lock:
            entry = self._nodes.get(node_id)
            if not entry or not entry["active"]: raise UriBusAuthError("MESH_UNTRUSTED", f"node {node_id} not trusted", status_http=401)
            allowed = entry["roles"]
            if "*" in allowed:
                if "system" in claimed and "system" not in allowed: raise UriBusAuthError("MESH_ROLE_FORBIDDEN", "system role cannot be claimed via wildcard")
                return
            if denied := [r for r in claimed if r not in allowed]:
                raise UriBusAuthError("MESH_ROLE_FORBIDDEN", f"node {node_id} cannot claim roles {denied}")


class InMemoryUriTransport:
    """Process-local multi-node pub/sub + request/reply transport enforcing `deny_cloud_exports`."""
    def __init__(self, *, deny_cloud_exports: tuple[str, ...] = ("urtl.>", "tlml.>")) -> None:
        self.deny_cloud_exports, self._subs, self._rr_cursor, self._reconnect_cbs, self._lock = tuple(deny_cloud_exports), [], {}, [], threading.RLock()
    def on_reconnect(self, cb: Callable[[], None]) -> None:
        with self._lock: self._reconnect_cbs.append(cb)
    def notify_reconnected(self) -> int:
        with self._lock: cbs = list(self._reconnect_cbs)
        for cb in cbs: cb()
        return len(cbs)
    def subscribe(self, pattern: str, handler: Callable[[str, Any], Any], *, queue: str | None = None, subscriber_site: str = "local") -> Callable[[], None]:
        sub = {"pattern": pattern, "handler": handler, "queue": queue, "site": subscriber_site}
        with self._lock: self._subs.append(sub)
        return lambda: self._subs.remove(sub) if sub in self._subs else None
    def _candidates(self, subject: str, *, for_request: bool = False) -> list[dict[str, Any]]:
        is_local_only = any(subject_matches(subject, p) for p in self.deny_cloud_exports)
        with self._lock:
            direct, groups = [], {}
            for s in self._subs:
                if (is_local_only and s["site"] == "cloud") or not subject_matches(subject, s["pattern"]): continue
                groups.setdefault((s["queue"], s["pattern"]), []).append(s) if s["queue"] else direct.append(s)
            for key, members in groups.items():
                idx = self._rr_cursor.get(key, 0) % len(members)
                self._rr_cursor[key] = idx + 1
                ordered = members[idx:] + members[:idx]
                direct.extend(ordered if for_request else [ordered[0]])
            return direct
    def publish(self, subject: str, message: Any) -> int:
        delivered = 0
        for s in self._candidates(subject, for_request=False):
            try:
                s["handler"](subject, message)
                delivered += 1
            except Exception: continue  # noqa: BLE001
        return delivered
    def request(self, subject: str, message: Any) -> dict[str, Any]:
        for s in self._candidates(subject, for_request=True):
            try: reply = s["handler"](subject, message)
            except UriBusNotFoundError as exc:
                if exc.code == "NO_HANDLER": continue
                raise
            if isinstance(reply, dict): return reply
        raise UriBusNotFoundError("NO_RESPONDERS", f"no responder for {subject}", retryable=True)


_MAX_HTTP_RESPONSE_BYTES = 1_048_576
_MAX_HTTP_ERROR_BYTES = 65_536


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _is_loopback_host(host: str) -> bool:
    if host == "localhost": return True
    try: return bool(ipaddress.ip_address(host).is_loopback)
    except ValueError: return False


class HttpLoopbackUriTransport:
    """Zero-dependency HTTP client for the shared loopback `uritime-urtlog-api` `/v1/uribus/*` bus."""
    def __init__(self, base_url: str = "http://127.0.0.1:18799", *, principal: str = "heyasa", roles: Iterable[str] = ("assistant",), clearance: str = "internal", timeout_s: float = 10.0, allow_remote: bool = False) -> None:
        cleaned_url = str(base_url).strip().rstrip("/")
        parsed = urlsplit(cleaned_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            raise UriBusPlacementError("REMOTE_LOOPBACK_REFUSED", f"invalid UriBus base URL: {cleaned_url!r}")
        host = (parsed.hostname or "").strip().lower()
        is_loopback = _is_loopback_host(host)
        if not allow_remote and not is_loopback:
            raise UriBusPlacementError("REMOTE_LOOPBACK_REFUSED", f"refusing non-loopback host {host}")
        self.base_url, self.principal, self.roles, self.clearance, self.timeout_s = cleaned_url, principal, tuple(roles), clearance, float(timeout_s)
        self._opener = build_opener(ProxyHandler({}), _NoRedirect) if is_loopback else build_opener(_NoRedirect)
    def _req(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Accept": "application/json", "X-Urtlog-Principal": self.principal, "X-Urtlog-Roles": ",".join(self.roles), "X-Urtlog-Clearance": self.clearance}
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        if data is not None: headers["Content-Type"] = "application/json"
        req = Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw_bytes = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw_bytes) > _MAX_HTTP_RESPONSE_BYTES:
                raise UriBusError("URIBUS_RESPONSE_TOO_LARGE", f"response exceeded {_MAX_HTTP_RESPONSE_BYTES} bytes on {method} {path}", status_http=502, retryable=False)
            raw = raw_bytes.decode("utf-8")
        except HTTPError as exc:
            try: payload = json.loads(exc.read(_MAX_HTTP_ERROR_BYTES).decode("utf-8", errors="replace"))
            except json.JSONDecodeError: payload = None
            err = payload if isinstance(payload, dict) else {}
            raise UriBusError(str(err.get("code") or f"HTTP_{exc.code}"), str(err.get("message") or err.get("error") or f"HTTP {exc.code}"), status_http=exc.code, retryable=err.get("retryable") is True) from None
        except (URLError, TimeoutError, OSError) as exc:
            raise UriBusError("URIBUS_UNREACHABLE", f"transport failure on {method} {path}: {exc}", status_http=503, retryable=True) from exc
        try: decoded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise UriBusError("URIBUS_INVALID_RESPONSE", f"invalid JSON object from {path}: {exc}", status_http=502, retryable=False) from exc
        if not isinstance(decoded, dict):
            raise UriBusError("URIBUS_INVALID_RESPONSE", f"invalid JSON object from {path}", status_http=502, retryable=False)
        return decoded
    def status(self) -> dict[str, Any]: return self._req("GET", "/v1/uribus/status")
    def call(self, uri: str, arguments: dict[str, Any] | None = None, *, tenant: str = "default", idempotency_key: str | None = None, plan_only: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"uri": uri, "arguments": arguments or {}, "tenant": tenant, "plan_only": plan_only}
        if idempotency_key: payload["idempotency_key"] = idempotency_key
        return self._req("POST", "/v1/uribus/call", payload)
    def recover(self, *, tenant: str | None = None, reexecute: bool = False, limit: int = 200) -> dict[str, Any]:
        return self._req("POST", "/v1/uribus/recover", {"tenant": tenant, "reexecute": reexecute, "limit": limit})


class UriBus:
    """Unified URI process bus backed by URTLog PLAN->LOG persistence, priority lanes, and mesh signatures."""
    def __init__(
        self, store: UrtLogStore, *, node_id: str = "local", site: str = "local", tenant: str = "default",
        transport: InMemoryUriTransport | None = None, signer: UriBusSigner | None = None, trust: UriBusTrustStore | None = None,
        catalog: PolyglotUriCatalog | None = None, vault: UrnVault | None = None, max_args_bytes: int = 65_536,
        register_builtins: bool = True, store_lock: threading.RLock | None = None,
    ) -> None:
        self.store, self.node_id, self.site, self.tenant = store, node_id, site, tenant
        self.transport, self.signer, self.trust, self.catalog, self.vault = transport, signer, trust, catalog, vault
        self.max_args_bytes, self.lanes, self.telemetry = int(max_args_bytes), PriorityLaneQueue(), TelemetryWindow()
        self._handlers: list[dict[str, Any]] = []
        self._idempotency = UriBusIdempotency(store)
        self._idem_locks: dict[str, threading.Lock] = {}
        self._unsubs: list[Callable[[], None]] = []
        self._lock = threading.RLock()
        self._vault_lock = threading.Lock()
        self._db_lock_obj = store_lock if store_lock is not None else threading.RLock()
        if transport is not None: self.attach(transport)
        if register_builtins:
            from .uribus_pilot import register_uribus_pilot_handlers
            register_uribus_pilot_handlers(self)

    def _db_lock(self) -> threading.RLock:
        return self._db_lock_obj

    def attach(self, transport: InMemoryUriTransport) -> None:
        self.transport = transport
        self._unsubs.append(transport.subscribe(f"poa.{self.tenant}.>", self._on_poa_message, queue="uribus", subscriber_site=self.site))
    def close(self) -> None:
        for fn in self._unsubs: fn()
        self._unsubs.clear()
    def register_handler(self, uri_pattern: str, fn: Callable[[dict[str, Any], CommandEnvelope], Any], *, allowed_roles: Iterable[str] | None = None, sensitivity: str = "internal", placement_mode: str = "any", store_result_in_vault: bool = False, reconcile_fn: Callable[[dict[str, Any], CommandEnvelope], tuple[bool, Any]] | None = None, concurrent_io: bool = False, ephemeral_if: Callable[[Any], bool] | None = None, revision: str | None = None) -> None:
        """Register a handler pattern on this node; an exact duplicate pattern is refused.

        `_match_handler` resolves a call to the first matching pattern, so a second
        registration under an identical pattern is unreachable dead code: it cannot take
        effect and it hides which implementation actually serves the route. Refusing it
        keeps handler ownership explicit (profile `forbidHandlerShadowing`). Distinct but
        overlapping patterns stay allowed, because their ambiguity is observable per route
        in `evaluate_uribus_autonomy_conformance` (`shadowed_routes`) rather than inferred.

        A wildcard role is refused for the same reason the profile states
        `forbidWildcardRoles`: `_authorize_local` treats `"*"` in an allowlist as "every
        role passes", which is an allowlist nobody wrote. `allowed_roles=None` keeps its
        existing meaning (no role restriction) and is a separate, recorded gap.

        `revision` names the operation contract this handler implements (BUS-02). It is
        bound into every idempotency digest, so a key settled under one revision is a
        conflict, never a replay, under another. `None` keeps the pre-revision digest and
        therefore every receipt recorded before revisions existed.
        """
        roles = None if allowed_roles is None else frozenset(allowed_roles)
        if revision is not None and (not isinstance(revision, str) or not revision.strip() or any(ord(ch) < 32 for ch in revision)):
            raise UriBusError("INVALID_REVISION", f"handler pattern {uri_pattern} has an invalid revision")
        with self._lock:
            if roles is not None and "*" in roles:
                raise UriBusError("WILDCARD_ROLE_FORBIDDEN", f"handler pattern {uri_pattern} declares the wildcard role '*'")
            if any(handler["pattern"] == uri_pattern for handler in self._handlers):
                raise UriBusConflictError("HANDLER_EXISTS", f"handler pattern {uri_pattern} is already registered on {self.node_id}")
            self._handlers.append({"pattern": uri_pattern, "fn": fn, "roles": roles, "sensitivity": sensitivity, "placement_mode": placement_mode, "store_result_in_vault": bool(store_result_in_vault), "reconcile_fn": reconcile_fn, "concurrent_io": bool(concurrent_io), "ephemeral_if": ephemeral_if, "revision": revision})

    def mark_concurrent_io(self, *uri_patterns: str, concurrent_io: bool = True) -> int:
        targets = frozenset(uri_patterns)
        updated = 0
        with self._lock:
            for handler in self._handlers:
                if handler["pattern"] in targets:
                    handler["concurrent_io"] = bool(concurrent_io)
                    updated += 1
        return updated
    @staticmethod
    def _handler_info(handler: dict[str, Any]) -> HandlerInfo:
        return HandlerInfo(pattern=handler["pattern"], roles=handler["roles"], sensitivity=handler["sensitivity"],
                           placement_mode=handler["placement_mode"],
                           store_result_in_vault=bool(handler["store_result_in_vault"]),
                           concurrent_io=bool(handler["concurrent_io"]), revision=handler.get("revision"))

    def handler_patterns(self) -> tuple[str, ...]:
        """Sorted registered patterns; a consistent snapshot taken under the registry lock."""
        with self._lock:
            return tuple(sorted(handler["pattern"] for handler in self._handlers))

    def handlers(self, *, concurrent_io: bool | None = None) -> tuple[HandlerInfo, ...]:
        """Snapshot of registered handlers sorted by pattern, optionally filtered by `concurrent_io`."""
        with self._lock:
            infos = [self._handler_info(handler) for handler in self._handlers]
        if concurrent_io is not None:
            infos = [info for info in infos if info.concurrent_io is bool(concurrent_io)]
        return tuple(sorted(infos, key=lambda info: info.pattern))

    def resolve_handler(self, uri: str) -> HandlerInfo | None:
        """The handler that would serve `uri` (first matching pattern, as dispatch resolves it)."""
        handler = self._match_handler(uri)
        return None if handler is None else self._handler_info(handler)

    def authorize_handler_roles(self, uri: str, roles: Iterable[str]) -> HandlerInfo | None:
        """Role preflight with dispatch semantics: None without a handler, FORBIDDEN when no role is allowed."""
        info = self.resolve_handler(uri)
        if info is not None and not _roles_allow(info.roles, roles):
            raise UriBusAuthError("FORBIDDEN", f"roles {sorted(set(roles))} not allowed for {uri}")
        return info

    def _match_handler(self, uri_raw: str) -> dict[str, Any] | None:
        with self._lock: return next((h for h in self._handlers if uri_matches(uri_raw, (h["pattern"],))), None)
    @staticmethod
    def _input_digest(op_uri: OperationUri, args: dict[str, Any], handler: dict[str, Any] | None) -> str:
        """Idempotency input digest: URI and arguments, plus the operation revision when declared."""
        revision = handler.get("revision") if handler is not None else None
        bound: dict[str, Any] = {"uri": op_uri.raw, "args": args}
        if revision is not None:
            bound["revision"] = revision
        return hashlib.sha256(canonical_bus_bytes(bound)).hexdigest()

    def _idem_id(self, tenant: str, actor: str, uri_raw: str, key: str) -> str:
        return hashlib.sha256(f"{tenant}\x00{actor}\x00{uri_raw}\x00{key}".encode("utf-8")).hexdigest()[:24]
    def _idem_lock(self, idem_id: str) -> threading.Lock:
        with self._lock:
            if idem_id not in self._idem_locks:
                if len(self._idem_locks) >= 4096:
                    if (victim := next((k for k, lk in self._idem_locks.items() if not lk.locked()), None)) is not None: del self._idem_locks[victim]
                self._idem_locks[idem_id] = threading.Lock()
            return self._idem_locks[idem_id]

    def _on_poa_message(self, subject: str, message: Any) -> dict[str, Any]:
        payload = message
        if isinstance(message, dict) and "sig" in message and "body" in message:
            if self.trust is None: raise UriBusAuthError("MESH_UNTRUSTED", "received signed message without trust store", status_http=401)
            sender = self.trust.verify(message)
            payload = message["body"]
            self.trust.assert_roles(sender, payload.get("roles") or ())
        uri_raw = str(payload.get("uri") or "")
        if self._match_handler(uri_raw) is None: raise UriBusNotFoundError("NO_HANDLER", f"no handler on {self.node_id} for {uri_raw}", retryable=True)
        return self.call(
            uri_raw, payload.get("arguments") or {}, actor=str(payload.get("actor") or "remote"), roles=tuple(payload.get("roles") or ()),
            tenant=str(payload.get("tenant") or self.tenant), idempotency_key=payload.get("idempotency_key"),
            sensitivity=payload.get("sensitivity"), placement_mode=payload.get("placement_mode"),
            causation_id=payload.get("causation_id"), parent_run_id=payload.get("parent_run_id"), _remote_hop=True,
        )

    def _authorize_local(self, op_uri: OperationUri, handler: dict[str, Any] | None, roles: Iterable[str]) -> dict[str, Any]:
        if handler is None:
            raise UriBusNotFoundError("NO_HANDLER", f"no handler registered for {op_uri.raw}")
        role_set = set(roles)
        if not _roles_allow(handler["roles"], role_set):
            raise UriBusAuthError("FORBIDDEN", f"roles {sorted(role_set)} not allowed for {op_uri.raw}")
        return handler

    def _existing_settled_receipt(self, idem_id: str, input_digest: str) -> dict[str, Any] | None:
        if (claim := self._idempotency._fast_settled_replay(idem_id, input_digest)) is not None and claim.receipt is not None:
            if failure := _replayed_typed_error(claim.receipt):
                raise failure
            return {**claim.receipt, "replayed": True}
        # Isolated query-only snapshot, never the shared writer connection (RC5.52/53).
        with self.store._evidence_reader() as reader:
            reader.execute("BEGIN")
            prior = _legacy_claim(reader, idem_id)
            if prior is None:
                return None
            prior_digest, _plan_id, phase, log_event_id = prior
            if prior_digest != input_digest:
                raise UriBusConflictError("IDEMPOTENCY_CONFLICT", "idempotency key reused with different arguments")
            if phase == "settled" and log_event_id:
                row = reader.execute(
                    "SELECT record_json FROM events WHERE event_id = ?", (log_event_id,)
                ).fetchone()
                if row is not None:
                    receipt = json.loads(row["record_json"])["metadata"]["receipt"]
                    if failure := _replayed_typed_error(receipt):
                        raise failure
                    return {**receipt, "replayed": True}
        return None

    def _record_preflight_refusal(
        self,
        op_uri: OperationUri,
        *,
        exc: UriBusError,
        actor: str,
        roles: Iterable[str],
        eff_tenant: str,
        eff_sens: str,
        eff_place: str,
        input_digest: str,
        causation_id: str | None,
        parent_run_id: str | None,
    ) -> None:
        command_id = uuid.uuid4().hex
        refusal_rec = UrtEventRecord(
            event_id=f"uribus-refusal-{command_id[:16]}",
            kind="log",
            source="uribus",
            urt=UrtTime(at_us=_now_us()),
            uri=op_uri,
            status="failed",
            stage="completed",
            log_type="error",
            actor=f"uribus:{self.node_id}",
            sensitivity=eff_sens,
            owner_principal=actor,
            # A refusal settles nothing. Settlements are keyed by `causation_id`, so copying
            # the caller's value here marked another, possibly still-pending plan as failed
            # and made `recover_unsettled_plans` skip it forever. Lineage is preserved in
            # metadata instead, outside the settlement key space.
            causation_id=None,
            run_id=command_id,
            parent_run_id=parent_run_id or command_id,
            summary=f"REFUSED {op_uri.raw} -> {exc.code}",
            metadata={
                "tenant": eff_tenant,
                "roles": list(roles),
                "input_digest": input_digest,
                "placement_mode": eff_place,
                "requested_causation_id": causation_id,
                "error": {**exc.as_dict(), "status_http": exc.status_http},
            },
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        self.store.append(refusal_rec)

    def _execute_local(self, op_uri: OperationUri, args: dict[str, Any], env: CommandEnvelope, *, roles: Iterable[str]) -> Any:
        if env.placement_mode == "local-only" and self.site == "cloud":
            raise UriBusPlacementError("PLACEMENT_LOCAL_ONLY", f"{op_uri.raw} cannot execute on cloud node")
        handler = self._authorize_local(op_uri, self._match_handler(op_uri.raw), roles)
        if handler.get("concurrent_io"):
            return handler["fn"](args, env)
        with self._db_lock():
            return handler["fn"](args, env)

    def try_fast_replay(
        self, uri: str | OperationUri, arguments: dict[str, Any] | None = None, *,
        actor: str = "system", tenant: str | None = None, idempotency_key: str | None = None, conn: Any = None,
        roles: Iterable[str] = (),
    ) -> dict[str, Any] | None:
        """Serve clean settled idempotent replays without opening a writer transaction.

        A replay is re-authorized against the handler as registered now (BUS-02): a caller
        whose role no longer passes gets FORBIDDEN, not the earlier result. Without a local
        handler there is nothing to authorize against, so the caller takes the full path.
        """
        if not idempotency_key: return None
        op_uri = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
        handler = self._match_handler(op_uri.raw)
        if handler is None: return None
        self._authorize_local(op_uri, handler, roles)
        eff_tenant, args = tenant or self.tenant, dict(arguments or {})
        enforce_inline_payload_limit(args, max_bytes=self.max_args_bytes)
        input_digest = self._input_digest(op_uri, args, handler)
        claim = self._idempotency._fast_settled_replay(self._idem_id(eff_tenant, actor, op_uri.raw, idempotency_key), input_digest, conn=conn)
        if claim is None or claim.receipt is None: return None
        if failure := _replayed_typed_error(claim.receipt): raise failure
        return {**claim.receipt, "replayed": True}

    def call(
        self, uri: str | OperationUri, arguments: dict[str, Any] | None = None, *, actor: str = "system",
        roles: Iterable[str] = (), tenant: str | None = None, idempotency_key: str | None = None,
        sensitivity: str | None = None, placement_mode: str | None = None, causation_id: str | None = None,
        parent_run_id: str | None = None, plan_only: bool = False, _remote_hop: bool = False,
        requires_explicit_execution: bool = False,
    ) -> dict[str, Any]:
        if requires_explicit_execution and not plan_only:
            raise ValueError("the explicit execution policy requires a plan-only request")
        op_uri = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
        eff_tenant, args = tenant or self.tenant, dict(arguments or {})
        enforce_inline_payload_limit(args, max_bytes=self.max_args_bytes)
        handler = self._match_handler(op_uri.raw)
        eff_sens = sensitivity or (handler["sensitivity"] if handler else "internal")
        eff_place = placement_mode or (handler["placement_mode"] if handler else "any")
        if eff_sens in {"restricted", "secret"} and not placement_mode and eff_place == "any": eff_place = "local-only"
        if eff_place == "local-only" and self.site == "cloud" and (handler is not None or _remote_hop or self.transport is None or plan_only):
            raise UriBusPlacementError("PLACEMENT_LOCAL_ONLY", f"{op_uri.raw} cannot execute on cloud node")
        input_digest = self._input_digest(op_uri, args, handler)
        idem_id = self._idem_id(eff_tenant, actor, op_uri.raw, idempotency_key) if idempotency_key else None
        with (self._idem_lock(idem_id) if idem_id is not None else nullcontext()):
            return self._dispatch_call(
                op_uri, args, handler=handler, actor=actor, roles=roles, eff_tenant=eff_tenant,
                eff_sens=eff_sens, eff_place=eff_place, idempotency_key=idempotency_key, idem_id=idem_id,
                input_digest=input_digest, sensitivity=sensitivity, placement_mode=placement_mode,
                causation_id=causation_id, parent_run_id=parent_run_id, plan_only=plan_only, _remote_hop=_remote_hop,
                requires_explicit_execution=requires_explicit_execution,
            )

    def _can_forward_remote(
        self, handler: dict[str, Any] | None, *, _remote_hop: bool, plan_only: bool,
    ) -> bool:
        return handler is None and not _remote_hop and self.transport is not None and not plan_only

    def _forward_remote_call(
        self, op_uri: OperationUri, args: dict[str, Any], *, actor: str, roles: Iterable[str],
        eff_tenant: str, idempotency_key: str | None, sensitivity: str | None,
        placement_mode: str | None, causation_id: str | None, parent_run_id: str | None,
    ) -> dict[str, Any]:
        fwd = {
            "uri": op_uri.raw, "arguments": args, "actor": actor, "roles": list(roles),
            "tenant": eff_tenant, "idempotency_key": idempotency_key,
            "sensitivity": sensitivity, "placement_mode": placement_mode,
            "causation_id": causation_id, "parent_run_id": parent_run_id,
        }
        return self.transport.request(poa_bus_subject(op_uri, eff_tenant), self.signer.sign(fwd) if self.signer else fwd)

    def _authorize_or_record_refusal(
        self, op_uri: OperationUri, handler: dict[str, Any] | None, *, actor: str, roles: Iterable[str],
        eff_tenant: str, eff_sens: str, eff_place: str, input_digest: str,
        causation_id: str | None, parent_run_id: str | None,
    ) -> None:
        try:
            # Re-authorize before any replay (BUS-02): a settled receipt is not a standing grant.
            self._authorize_local(op_uri, handler, roles)
        except UriBusError as exc:
            self._record_preflight_refusal(
                op_uri,
                exc=exc,
                actor=actor,
                roles=roles,
                eff_tenant=eff_tenant,
                eff_sens=eff_sens,
                eff_place=eff_place,
                input_digest=input_digest,
                causation_id=causation_id,
                parent_run_id=parent_run_id,
            )
            raise

    def _replay_settled_receipt(self, idem_id: str | None, input_digest: str) -> dict[str, Any] | None:
        if idem_id is None:
            return None
        return self._existing_settled_receipt(idem_id, input_digest)

    def _build_plan_record(
        self, op_uri: OperationUri, args: dict[str, Any], *, actor: str, roles: Iterable[str],
        eff_tenant: str, eff_sens: str, eff_place: str, idempotency_key: str | None,
        idem_id: str | None, input_digest: str, causation_id: str | None,
        parent_run_id: str | None, requires_explicit_execution: bool,
    ) -> tuple[UrtEventRecord, CommandEnvelope]:
        command_id = uuid.uuid4().hex
        plan_id = f"uribus-plan-{command_id[:16]}"
        metadata = {
            "tenant": eff_tenant, "arguments": args, "roles": list(roles),
            "idempotency_key": idempotency_key, "idem_id": idem_id,
            "input_digest": input_digest, "placement_mode": eff_place,
        }
        if requires_explicit_execution:
            metadata["requires_explicit_execution"] = True
        plan_rec = UrtEventRecord(
            event_id=plan_id, kind="intent", source="uribus", urt=UrtTime(at_us=_now_us()),
            uri=op_uri, status="planned", stage="commissioned", actor=actor,
            sensitivity=eff_sens, owner_principal=actor, causation_id=causation_id,
            run_id=command_id, parent_run_id=parent_run_id or command_id,
            summary=f"PLAN {op_uri.raw}", metadata=metadata,
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        return plan_rec, self._command_for_plan(plan_rec, eff_tenant)

    def _ephemeral_predicate(
        self, handler: dict[str, Any] | None, *, idem_id: str | None, plan_only: bool, _remote_hop: bool,
    ) -> Any:
        if handler is None or idem_id is not None or plan_only or _remote_hop:
            return None
        return handler.get("ephemeral_if")

    def _dispatch_ephemeral_call(
        self, op_uri: OperationUri, args: dict[str, Any], plan_rec: UrtEventRecord,
        cmd_env: CommandEnvelope, ephemeral_if: Any, *, actor: str, roles: Iterable[str],
        eff_tenant: str, eff_sens: str, eff_place: str, idem_id: str | None, input_digest: str,
    ) -> dict[str, Any]:
        try:
            result = self._execute_local(op_uri, args, cmd_env, roles=roles)
        except UriBusError as exc:
            self.store.append(plan_rec)
            return self._finish_execution(
                plan_rec, cmd_env, roles=roles, idem_id=idem_id, input_digest=input_digest,
                precomputed_error=({**exc.as_dict(), "status_http": exc.status_http}, exc),
            )
        except Exception as exc:  # noqa: BLE001
            self.store.append(plan_rec)
            return self._finish_execution(
                plan_rec, cmd_env, roles=roles, idem_id=idem_id, input_digest=input_digest,
                precomputed_error=({"code": "EXECUTION_ERROR", "message": str(exc)[:240], "retryable": False}, None),
            )
        if bool(ephemeral_if(result)):
            subj = urt_bus_subject(
                op_uri, eff_tenant, mode="log",
                cloud_allowed=(eff_sens not in {"restricted", "secret"} and eff_place != "local-only"),
            )
            return {
                "schema": URIBUS_SCHEMA, "ok": True, "status": "succeeded",
                "uri": op_uri.raw, "tenant": eff_tenant, "actor": actor,
                "command_id": plan_rec.run_id, "plan_event_id": None, "log_event_id": None,
                "node": self.node_id, "subject": subj, "replayed": False,
                "ephemeral": True, "result": result,
            }
        self.store.append(plan_rec)
        return self._finish_execution(
            plan_rec, cmd_env, roles=roles, idem_id=idem_id, input_digest=input_digest,
            preobserved_result=(True, result), mark_reconciled=False,
        )

    def _load_claimed_plan(
        self, claim_plan_event_id: str, *, eff_tenant: str, requires_explicit_execution: bool,
    ) -> tuple[UrtEventRecord, CommandEnvelope]:
        with self._db_lock():
            saved = self.store.get_record(claim_plan_event_id)
        if saved is None:
            raise UriBusConflictError("IDEMPOTENCY_EXPIRED", "idempotency key refers to a retained reservation without its event")
        if requires_explicit_execution and saved.metadata.get("requires_explicit_execution") is not True:
            raise UriBusConflictError(
                "EXPLICIT_EXECUTION_POLICY_MISMATCH",
                "the existing plan uses a different execution policy",
            )
        return saved, self._command_for_plan(saved, eff_tenant)

    def _claim_or_persist_plan(
        self, plan_rec: UrtEventRecord, cmd_env: CommandEnvelope, *, eff_tenant: str,
        idem_id: str | None, plan_only: bool, requires_explicit_execution: bool,
    ) -> tuple[UrtEventRecord, CommandEnvelope, dict[str, Any] | None]:
        if idem_id is None:
            self.store.append(plan_rec)
            return plan_rec, cmd_env, None
        claim = self._idempotency.claim(plan_rec, plan_only=plan_only)
        if claim.status == "conflict":
            raise UriBusConflictError("IDEMPOTENCY_CONFLICT", "idempotency key reused with different arguments")
        if claim.status == "in_progress":
            raise UriBusConflictError("IDEMPOTENCY_IN_PROGRESS", f"plan {claim.plan_event_id} is unsettled", retryable=True)
        if claim.receipt is not None:
            if failure := _replayed_typed_error(claim.receipt):
                raise failure
            return plan_rec, cmd_env, {**claim.receipt, "replayed": True}
        if claim.status == "expired":
            raise UriBusConflictError("IDEMPOTENCY_EXPIRED", "idempotency key refers to a retained reservation without its event")
        if claim.plan_event_id != plan_rec.event_id:
            plan_rec, cmd_env = self._load_claimed_plan(
                claim.plan_event_id, eff_tenant=eff_tenant, requires_explicit_execution=requires_explicit_execution,
            )
        return plan_rec, cmd_env, None

    def _planned_receipt(
        self, plan_rec: UrtEventRecord, *, eff_tenant: str, original_plan_id: str,
    ) -> dict[str, Any]:
        return {
            "schema": URIBUS_SCHEMA, "ok": True, "status": "planned",
            "uri": plan_rec.uri.raw, "tenant": eff_tenant, "command_id": plan_rec.run_id,
            "plan_event_id": plan_rec.event_id, "node": self.node_id,
            "replayed": plan_rec.event_id != original_plan_id,
        }

    def _dispatch_call(
        self, op_uri: OperationUri, args: dict[str, Any], *, handler: dict[str, Any] | None,
        actor: str, roles: Iterable[str], eff_tenant: str, eff_sens: str, eff_place: str,
        idempotency_key: str | None, idem_id: str | None, input_digest: str,
        sensitivity: str | None, placement_mode: str | None, causation_id: str | None,
        parent_run_id: str | None, plan_only: bool, _remote_hop: bool,
        requires_explicit_execution: bool = False,
    ) -> dict[str, Any]:
        if self._can_forward_remote(handler, _remote_hop=_remote_hop, plan_only=plan_only):
            return self._forward_remote_call(
                op_uri, args, actor=actor, roles=roles, eff_tenant=eff_tenant,
                idempotency_key=idempotency_key, sensitivity=sensitivity, placement_mode=placement_mode,
                causation_id=causation_id, parent_run_id=parent_run_id,
            )
        self._authorize_or_record_refusal(
            op_uri, handler, actor=actor, roles=roles, eff_tenant=eff_tenant,
            eff_sens=eff_sens, eff_place=eff_place, input_digest=input_digest,
            causation_id=causation_id, parent_run_id=parent_run_id,
        )
        if (replayed := self._replay_settled_receipt(idem_id, input_digest)) is not None:
            return replayed
        plan_rec, cmd_env = self._build_plan_record(
            op_uri, args, actor=actor, roles=roles, eff_tenant=eff_tenant,
            eff_sens=eff_sens, eff_place=eff_place, idempotency_key=idempotency_key,
            idem_id=idem_id, input_digest=input_digest, causation_id=causation_id,
            parent_run_id=parent_run_id, requires_explicit_execution=requires_explicit_execution,
        )
        original_plan_id = plan_rec.event_id
        if (ephemeral_if := self._ephemeral_predicate(handler, idem_id=idem_id, plan_only=plan_only, _remote_hop=_remote_hop)) is not None:
            return self._dispatch_ephemeral_call(
                op_uri, args, plan_rec, cmd_env, ephemeral_if,
                actor=actor, roles=roles, eff_tenant=eff_tenant,
                eff_sens=eff_sens, eff_place=eff_place, idem_id=idem_id, input_digest=input_digest,
            )
        plan_rec, cmd_env, claimed_receipt = self._claim_or_persist_plan(
            plan_rec, cmd_env, eff_tenant=eff_tenant, idem_id=idem_id,
            plan_only=plan_only, requires_explicit_execution=requires_explicit_execution,
        )
        if claimed_receipt is not None:
            return claimed_receipt
        if plan_only:
            return self._planned_receipt(plan_rec, eff_tenant=eff_tenant, original_plan_id=original_plan_id)
        return self._finish_execution(plan_rec, cmd_env, roles=roles, idem_id=idem_id, input_digest=input_digest)
    def _command_for_plan(self, plan: UrtEventRecord, tenant: str) -> CommandEnvelope:
        meta = plan.metadata
        return CommandEnvelope(uri=plan.uri, arguments=dict(meta.get("arguments") or {}), actor=plan.actor, command_id=plan.run_id or plan.event_id, correlation_id=plan.parent_run_id or plan.run_id or plan.event_id, tenant=tenant, causation_id=plan.event_id, idempotency_key=meta.get("idempotency_key"), placement_mode=str(meta.get("placement_mode") or "any"), max_args_bytes=self.max_args_bytes)

    def _finish_execution(
        self, plan_rec: UrtEventRecord, cmd_env: CommandEnvelope, *, roles: Iterable[str],
        idem_id: str | None, input_digest: str, preobserved_result: tuple[bool, Any] | None = None,
        precomputed_error: tuple[dict[str, Any], UriBusError | None] | None = None,
        mark_reconciled: bool = True,
    ) -> dict[str, Any]:
        log_id = f"uribus-log-{plan_rec.event_id.removeprefix('uribus-plan-')}"
        subj = urt_bus_subject(plan_rec.uri, cmd_env.tenant, mode="log", cloud_allowed=(plan_rec.sensitivity not in {"restricted", "secret"} and cmd_env.placement_mode != "local-only"))
        err_dict, result, raised = None, None, None
        if precomputed_error is not None:
            err_dict, raised = precomputed_error
        elif preobserved_result is not None:
            settled, result = preobserved_result
            if not settled:
                err_dict = {"code": "RECONCILE_FAILED", "message": "source state could not settle plan", "retryable": True}
        else:
            try: result = self._execute_local(plan_rec.uri, cmd_env.arguments, cmd_env, roles=roles)
            except UriBusError as exc:
                err_dict, raised = {**exc.as_dict(), "status_http": exc.status_http}, exc
            except Exception as exc: err_dict = {"code": "EXECUTION_ERROR", "message": str(exc)[:240], "retryable": False}  # noqa: BLE001
        from .uribus_pilot import store_uribus_result_in_vault
        ok = err_dict is None
        receipt: dict[str, Any] = {"schema": URIBUS_SCHEMA, "ok": ok, "status": "succeeded" if ok else "failed", "uri": plan_rec.uri.raw, "tenant": cmd_env.tenant, "actor": cmd_env.actor, "command_id": cmd_env.command_id, "plan_event_id": plan_rec.event_id, "log_event_id": log_id, "node": self.node_id, "subject": subj, "replayed": False, ("result" if ok else "error"): result if ok else err_dict}
        if preobserved_result is not None and mark_reconciled and ok: receipt["reconciled_from_source"] = True
        handler = self._match_handler(plan_rec.uri.raw)
        with self._vault_lock:
            result_ref, stored_receipt = store_uribus_result_in_vault(self.vault, tenant=cmd_env.tenant, plan_id=plan_rec.event_id, sensitivity=plan_rec.sensitivity, actor=cmd_env.actor, receipt=receipt, result=result, force_vault=bool(handler and handler.get("store_result_in_vault"))) if ok else (None, receipt)
        digest = f"sha256:{hashlib.sha256(canonical_bus_bytes(receipt)).hexdigest()}"
        outputs: list[DataRef] = [DataRef(urn=f"urn:uribus:{cmd_env.tenant}:receipt:{plan_rec.event_id}", role="receipt", digest=digest, sensitivity=plan_rec.sensitivity)]
        if result_ref is not None: outputs.append(result_ref)
        log_rec = UrtEventRecord(event_id=log_id, kind="log", source="uribus", urt=UrtTime(at_us=max(_now_us(), plan_rec.urt.at_us + 1)), uri=plan_rec.uri, outputs=tuple(outputs), status="succeeded" if ok else "failed", stage="completed", log_type="lifecycle" if ok else "error", actor=f"uribus:{self.node_id}", sensitivity=plan_rec.sensitivity, owner_principal=cmd_env.actor, causation_id=plan_rec.event_id, run_id=cmd_env.command_id, parent_run_id=plan_rec.parent_run_id, summary=f"LOG {plan_rec.uri.raw} -> {'succeeded' if ok else err_dict['code']}", metadata={"tenant": cmd_env.tenant, "idem_id": idem_id, "input_digest": input_digest, "receipt": stored_receipt}, custody=Custody(commissioned_by=cmd_env.actor, executed_by=f"uribus:{self.node_id}"))
        if idem_id is None: self.store.append(log_rec)
        else: self._idempotency.finish(log_rec)
        if self.transport is not None:
            msg = {"subject": subj, "record": log_rec.to_dict(), "receipt": stored_receipt}
            self.transport.publish(subj, self.signer.sign(msg) if self.signer is not None else msg)
        if raised is not None: raise raised
        return receipt

    def recover_unsettled_plans(self, ctx: AccessContext, *, tenant: str | None = None, reexecute: bool = False, limit: int = 200) -> dict[str, Any]:
        from .uribus_pilot import recovery_grant_allowed
        work_items: list[tuple[str, UrtEventRecord, str, dict[str, Any], CommandEnvelope]] = []
        with self._db_lock():
            plans = self.store.query(ctx, kind="intent", source="uribus", limit=limit, order_asc=False)
            settled = self.store.settled_plan_statuses(str(r["event_id"]) for r in plans) if plans else {}
            unsettled, recovered, skipped_unauthorized, skipped_details = [], [], [], []
            caller_roles = set(ctx.roles)
            skipped_claims: dict[str, str] = {}
            requires_explicit_execution: list[str] = []
            for row in reversed(plans):
                pid = str(row["event_id"])
                if pid in settled: continue
                meta = row.get("metadata") or {}
                row_tenant = str(meta.get("tenant") or self.tenant)
                if tenant and row_tenant != tenant: continue
                unsettled.append({"event_id": pid, "uri": row["uri"]["raw"], "tenant": row_tenant, "run_id": row.get("run_id")})
                if meta.get("requires_explicit_execution") is True:
                    requires_explicit_execution.append(pid)
                    continue
                if not reexecute or (plan_rec := self.store.get_record(pid)) is None:
                    continue
                if plan_rec.metadata.get("requires_explicit_execution") is True:
                    requires_explicit_execution.append(pid)
                    continue
                if (handler := self._match_handler(plan_rec.uri.raw)) is None:
                    continue
                if not recovery_grant_allowed(ctx, owner_principal=plan_rec.owner_principal, handler_roles=handler["roles"]):
                    skipped_unauthorized.append(pid)
                    skipped_details.append({"event_id": pid, "uri": plan_rec.uri.raw, "tenant": row_tenant, "owner_principal": plan_rec.owner_principal, "reason": "recovery_grant_denied"})
                    continue
                cmd_env = self._command_for_plan(plan_rec, row_tenant)
                if cmd_env.placement_mode == "local-only" and self.site == "cloud":
                    skipped_unauthorized.append(pid)
                    skipped_details.append({"event_id": pid, "uri": plan_rec.uri.raw, "tenant": row_tenant, "owner_principal": plan_rec.owner_principal, "reason": "placement_local_only"})
                    continue
                work_items.append((pid, plan_rec, row_tenant, handler, cmd_env))
        for pid, plan_rec, _row_tenant, handler, cmd_env in work_items:
            meta = plan_rec.metadata
            reconcile_fn, idem_id = handler.get("reconcile_fn"), meta.get("idem_id")
            input_digest = str(meta.get("input_digest") or "")
            if idem_id is not None:
                # A live or ambiguous prior execution can still be in flight. Recovery
                # only acquires plans explicitly persisted without starting a handler.
                claim = self._idempotency.claim(plan_rec, plan_only=True)
                if claim.status == "planned" and claim.plan_event_id == pid:
                    claim = self._idempotency.claim(plan_rec)
                if claim.status != "acquired":
                    skipped_claims[pid] = claim.status
                    continue
            preobserved = reconcile_fn(cmd_env.arguments, cmd_env) if reconcile_fn is not None else None
            pre = preobserved if (preobserved is not None and preobserved[0]) else None
            recovered.append(self._finish_execution(plan_rec, cmd_env, roles=caller_roles, idem_id=idem_id, input_digest=input_digest, preobserved_result=pre))
        return {
            "schema": "uritime.uribus.recovery/v1", "inspected": len(plans), "unsettled_count": len(unsettled),
            "recovered_count": len(recovered), "unsettled": unsettled, "recovered": recovered,
            "skipped_unauthorized": skipped_unauthorized, "skipped_unauthorized_details": skipped_details,
            "skipped_claims": skipped_claims,
            "requires_explicit_execution": requires_explicit_execution,
        }

    def enqueue(self, subject: str, payload: dict[str, Any], *, urgent: bool = False) -> LanePriority: return self.lanes.push(subject, payload, urgent=urgent)
    def drain_all(self) -> list[tuple[LanePriority, str, dict[str, Any]]]:
        items: list[tuple[LanePriority, str, dict[str, Any]]] = []
        while len(self.lanes): items.append(self.lanes.pop())
        return items
    def publish_telemetry(self, device_id: str, metric: str, value: Any, *, at_s: float | None = None) -> bool:
        return self.telemetry.ingest(device_id, metric, value, at_s=time.time() if at_s is None else at_s)

    def _coerce_refs(self, items: Iterable[str | DataRef], *, planned: bool, sensitivity: str) -> tuple[DataRef, ...]:
        refs: list[DataRef] = []
        for item in items:
            if isinstance(item, DataRef):
                refs.append(item)
            else:
                refs.append(DataRef(urn=str(item).strip(), planned=planned, sensitivity=sensitivity))
        return tuple(refs)

    def _emit_proactive_record(self, rec: UrtEventRecord, eff_tenant: str, eff_place: str, *, payload_extra: dict[str, Any] | None = None) -> str:
        with self._db_lock():
            self.store.append(rec)
        subj = urt_bus_subject(rec, eff_tenant, cloud_allowed=(rec.sensitivity not in {"restricted", "secret"} and eff_place != "local-only"))
        if self.transport is not None:
            msg: dict[str, Any] = {"subject": subj, "record": rec.to_dict()}
            if payload_extra:
                msg.update(payload_extra)
            self.transport.publish(subj, self.signer.sign(msg) if self.signer is not None else msg)
        return subj

    def publish_template(
        self, uri: str | OperationUri, *, steps: Iterable[dict[str, Any]] = (),
        parameters: dict[str, Any] | None = None, summary: str = "", actor: str = "system",
        tenant: str | None = None, sensitivity: str = "internal", placement_mode: str = "any",
        status: str = "active", inputs: Iterable[str | DataRef] = (), outputs: Iterable[str | DataRef] = (),
        metadata: dict[str, Any] | None = None, event_id: str | None = None,
    ) -> UrtEventRecord:
        """Persist and broadcast a timeless reusable workflow TEMPLATE onto UriBus."""
        op_uri = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
        eff_tenant, tid = tenant or self.tenant, event_id or f"uribus-tpl-{uuid.uuid4().hex[:16]}"
        step_list, param_map = [dict(s) for s in steps], dict(parameters or {})
        meta = {**(metadata or {}), "tenant": eff_tenant, "steps": step_list, "parameters": param_map, "placement_mode": placement_mode}
        rec = UrtEventRecord(
            event_id=tid, kind="template", source="uribus",
            urt=UrtTime(at_us=_now_us(), anchor="template"), uri=op_uri,
            inputs=self._coerce_refs(inputs, planned=True, sensitivity=sensitivity),
            outputs=self._coerce_refs(outputs, planned=True, sensitivity=sensitivity),
            status=status, stage="defined", log_type="template", actor=actor, sensitivity=sensitivity,
            owner_principal=actor, summary=summary or f"TEMPLATE {op_uri.raw}", metadata=meta,
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        self._emit_proactive_record(rec, eff_tenant, placement_mode)
        return rec

    def instantiate_template(
        self, template_event_id: str, *, at_us: int | None = None, arguments: dict[str, Any] | None = None,
        actor: str = "system", tenant: str | None = None, causation_id: str | None = None, step_seconds: int = 0,
    ) -> UrtEventRecord:
        """Materialize a timestamped PLAN (`kind='intent'`) from a stored TEMPLATE."""
        with self._db_lock():
            tpl = self.store.get_record(template_event_id)
        if tpl is None or tpl.kind != "template":
            raise UriBusNotFoundError("TEMPLATE_NOT_FOUND", f"template not found: {template_event_id}")
        tpl_meta = tpl.metadata or {}
        eff_tenant = tenant or str(tpl_meta.get("tenant") or self.tenant)
        eff_place = str(tpl_meta.get("placement_mode") or "any")
        cmd_id = uuid.uuid4().hex
        plan_rec = UrtEventRecord(
            event_id=f"uribus-plan-{cmd_id[:16]}", kind="intent", source="uribus",
            urt=UrtTime(at_us=_now_us() if at_us is None else int(at_us), step_seconds=int(step_seconds)),
            uri=tpl.uri, inputs=tpl.inputs, outputs=tpl.outputs, status="planned", stage="commissioned",
            log_type="lifecycle", actor=actor, sensitivity=tpl.sensitivity, owner_principal=actor,
            causation_id=causation_id or tpl.event_id, run_id=cmd_id, parent_run_id=cmd_id,
            summary=f"PLAN {tpl.uri.raw} (from {tpl.event_id})",
            metadata={"tenant": eff_tenant, "template_event_id": tpl.event_id, "arguments": dict(arguments or {}), "steps": list(tpl_meta.get("steps") or ()), "placement_mode": eff_place},
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        self._emit_proactive_record(plan_rec, eff_tenant, eff_place)
        return plan_rec

    def register_trigger(
        self, uri: str | OperationUri, *, on_uri_pattern: str = "*", on_kind: str = "sensor",
        on_statuses: Iterable[str] = ("alert", "critical"), target_template_id: str | None = None,
        target_uri: str | None = None, summary: str = "", actor: str = "system", tenant: str | None = None,
        sensitivity: str = "internal", placement_mode: str = "any", inputs: Iterable[str | DataRef] = (),
        outputs: Iterable[str | DataRef] = (), metadata: dict[str, Any] | None = None, event_id: str | None = None,
    ) -> UrtEventRecord:
        """Register and arm a reactive TRIGGER rule on UriBus for proactive sensor matching."""
        op_uri = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
        eff_tenant, trig_id = tenant or self.tenant, event_id or f"uribus-trg-{uuid.uuid4().hex[:16]}"
        rule = {"on_uri_pattern": str(on_uri_pattern), "on_kind": str(on_kind).lower(), "on_statuses": [str(s).lower() for s in on_statuses], "target_template_id": target_template_id, "target_uri": target_uri}
        meta = {**(metadata or {}), "tenant": eff_tenant, "trigger_rule": rule, "placement_mode": placement_mode}
        rec = UrtEventRecord(
            event_id=trig_id, kind="trigger", source="uribus",
            urt=UrtTime(at_us=_now_us(), anchor="reactive"), uri=op_uri,
            inputs=self._coerce_refs(inputs, planned=False, sensitivity=sensitivity),
            outputs=self._coerce_refs(outputs, planned=False, sensitivity=sensitivity),
            status="armed", stage="armed", log_type="trigger", actor=actor, sensitivity=sensitivity,
            owner_principal=actor, summary=summary or f"TRIGGER {op_uri.raw}", metadata=meta,
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        self._emit_proactive_record(rec, eff_tenant, placement_mode)
        return rec

    def publish_sensor(
        self, uri: str | OperationUri, *, status: str = "ok", readings: dict[str, Any] | None = None,
        summary: str = "", actor: str = "system", tenant: str | None = None, sensitivity: str = "internal",
        placement_mode: str = "any", inputs: Iterable[str | DataRef] = (), outputs: Iterable[str | DataRef] = (),
        metadata: dict[str, Any] | None = None, evaluate_triggers: bool = True, event_id: str | None = None,
    ) -> dict[str, Any]:
        """Publish a SENSOR reading onto UriBus, firing matching armed triggers and materializing PLANS."""
        op_uri = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
        eff_tenant, sensor_id = tenant or self.tenant, event_id or f"uribus-sns-{uuid.uuid4().hex[:16]}"
        eff_status = str(status).strip().lower()
        reading_map = dict(readings or {})
        meta = {**(metadata or {}), "tenant": eff_tenant, "readings": reading_map, "placement_mode": placement_mode}
        sensor_rec = UrtEventRecord(
            event_id=sensor_id, kind="sensor", source="uribus",
            urt=UrtTime(at_us=_now_us(), anchor="sensor"), uri=op_uri,
            inputs=self._coerce_refs(inputs, planned=False, sensitivity=sensitivity),
            outputs=self._coerce_refs(outputs, planned=False, sensitivity=sensitivity),
            status=eff_status, stage="observed", log_type="sensor", actor=actor, sensitivity=sensitivity,
            owner_principal=actor, summary=summary or f"SENSOR {op_uri.raw} -> {eff_status}", metadata=meta,
            custody=Custody(commissioned_by=actor, executed_by=f"uribus:{self.node_id}"),
        )
        subj = self._emit_proactive_record(sensor_rec, eff_tenant, placement_mode)
        fired_triggers, materialized_plans = [], []
        if evaluate_triggers:
            with self._db_lock():
                rows = self.store.conn.execute("SELECT record_json FROM events WHERE kind = 'trigger' AND status = 'armed' ORDER BY at_us ASC, seq ASC").fetchall()
            for row in rows:
                trig = UrtEventRecord.from_dict(json.loads(row["record_json"]))
                tmeta = trig.metadata or {}
                if str(tmeta.get("tenant") or self.tenant) != eff_tenant:
                    continue
                rule = tmeta.get("trigger_rule") or {}
                statuses = [str(s).lower() for s in (rule.get("on_statuses") or ())]
                if rule.get("on_kind", "sensor") != "sensor" or not uri_matches(op_uri.raw, (str(rule.get("on_uri_pattern") or "*"),)):
                    continue
                if statuses and eff_status not in statuses:
                    continue
                fired_rec = UrtEventRecord(
                    event_id=f"uribus-trgf-{uuid.uuid4().hex[:14]}", kind="trigger", source="uribus",
                    urt=UrtTime(at_us=max(_now_us(), sensor_rec.urt.at_us + 1), anchor="reactive"), uri=trig.uri,
                    inputs=(DataRef(urn=f"urn:uribus:{eff_tenant}:sensor:{sensor_rec.event_id}", role="sensor", sensitivity=sensor_rec.sensitivity),),
                    status="fired", stage="fired", log_type="trigger", actor=f"uribus:{self.node_id}",
                    sensitivity=trig.sensitivity, owner_principal=trig.owner_principal, causation_id=sensor_rec.event_id,
                    summary=f"TRIGGER FIRED {trig.uri.raw} by {op_uri.raw}",
                    metadata={"tenant": eff_tenant, "armed_trigger_id": trig.event_id, "sensor_event_id": sensor_rec.event_id, "sensor_status": eff_status, "readings": reading_map},
                    custody=Custody(commissioned_by=trig.owner_principal or trig.actor, executed_by=f"uribus:{self.node_id}"),
                )
                self._emit_proactive_record(fired_rec, eff_tenant, str(tmeta.get("placement_mode") or "any"))
                fired_triggers.append(fired_rec.event_id)
                if tpl_id := rule.get("target_template_id"):
                    plan_rec = self.instantiate_template(
                        str(tpl_id), actor=f"trigger:{trig.event_id}", tenant=eff_tenant, causation_id=fired_rec.event_id,
                        arguments={"sensor_event_id": sensor_rec.event_id, "sensor_uri": op_uri.raw, "sensor_status": eff_status, "readings": reading_map},
                    )
                    materialized_plans.append(plan_rec.event_id)
        return {"schema": "uritime.uribus.sensor-publish/v1", "sensor": sensor_rec.to_dict(), "subject": subj, "fired_triggers": fired_triggers, "materialized_plans": materialized_plans}

    def status(self) -> dict[str, Any]:
        patterns = list(self.handler_patterns())
        return {"schema": "uritime.uribus.status/v1", "node": self.node_id, "site": self.site, "tenant": self.tenant, "handlers": patterns, "lanes": self.lanes.stats(), "transport": type(self.transport).__name__ if self.transport else "local-store"}
