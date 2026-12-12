"""Isolated tests for explicit proposal-only mutating candidates (PLF-29710)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from unittest import mock

import pytest

from urtlog.adapters import PolyglotUriCatalog, ResolvedCapability
from urtlog.cli import main as cli_main
from urtlog.decision import UrtDecisionAdvisor
from urtlog.dsl import parse_dsl_line
from urtlog.executor import UrtExecutor
from urtlog.poa_catalog import ISSUER, SCHEMA
from urtlog.sdk import UrtClient
from urtlog.security import AccessContext, AclRule, SecurityPolicy, UrnVault
from urtlog.server import UrtServiceFacade
from urtlog.store import UrtLogStore


def _signed_snapshot(declarations: list[dict[str, object]]) -> dict[str, object]:
    now = datetime.now(timezone.utc)
    contract = {"schema": SCHEMA, "issuer": ISSUER, "declarations": declarations}
    body = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return {
        **contract,
        "revision": "sha256:" + sha256(body.encode("utf-8")).hexdigest(),
        "issued_at": (now - timedelta(seconds=10)).isoformat(),
        "expires_at": (now + timedelta(seconds=180)).isoformat(),
    }


def _seed_snapshot(client: UrtClient, declarations: list[dict[str, object]]) -> str:
    payload = _signed_snapshot(declarations)
    with mock.patch("urtlog.registry.fetch_poa_catalog", return_value=payload):
        return client.registry.refresh_poa_catalog()


def _write_descriptor(tmp_path: Path, entry_name: str, operations: list[dict[str, object]]) -> Path:
    entry = tmp_path / entry_name
    entry.write_text("def run():\n    return {'ok': True}\n", encoding="utf-8")
    desc = tmp_path / f"{entry_name}.json"
    desc.write_text(
        json.dumps(
            {
                "schema": "uritime.urtlog.advisory-bindings/v1",
                "operations": [
                    {**op, "entry": entry.name} if "entry" not in op else op for op in operations
                ],
            }
        ),
        encoding="utf-8",
    )
    return desc


def _declarations() -> list[dict[str, object]]:
    return [
        {
            "uri": "proc://heyasa/backlog/observe/v1",
            "system": "heyasa",
            "kind": "proc",
            "desc": "Read backlog status",
            "effects": ["read"],
            "urn": None,
            "aliases": [],
            "canonical": True,
        },
        {
            "uri": "proc://willman/projects/start/v1",
            "system": "willman",
            "kind": "proc",
            "desc": "Start governed project run",
            "effects": ["write"],
            "urn": None,
            "aliases": [],
            "canonical": True,
        },
    ]


@pytest.mark.parametrize(
    ("binding_effects", "available", "visible", "reason"),
    [
        (("read",), True, True, "admissible"),
        (("pure",), True, True, "binding_effects_mismatch"),
        (("read",), False, True, "binding_unavailable"),
        (("read",), True, False, "uri_not_visible"),
    ],
)
def test_candidate_diagnostics_match_d1_selection(
    tmp_path: Path, binding_effects: tuple[str, ...], available: bool, visible: bool, reason: str,
) -> None:
    uri = "proc://heyasa/backlog/observe/v1"
    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    rules = () if visible else (AclRule(target="uri", pattern=uri, denied_principals=frozenset({ctx.principal})),)
    catalog = PolyglotUriCatalog()
    catalog.register(ResolvedCapability(
        uri=uri,
        runtime="python",
        language="python",
        target=str(tmp_path / "observe.py"),
        entrypoint=tmp_path / "observe.py",
        effects=binding_effects,
        handler=(lambda _args, _inputs: {"ok": True}) if available else None,
    ))

    with UrtClient(tmp_path / "state", policy=SecurityPolicy(rules=rules), source="fixture") as client:
        _seed_snapshot(client, _declarations()[:1])
        diagnostics = client.registry.candidate_diagnostics(ctx, catalog)
        candidates = client.registry.decision_candidates(ctx, catalog)

    assert diagnostics["counts"]["admissible"] == len(candidates)
    assert diagnostics["counts"][reason] == 1
    assert sum(diagnostics["counts"].values()) == 1
    assert diagnostics["samples"][reason] == ([uri] if visible else [])


def test_mutating_proposals_excluded_by_default_and_require_effect_allowlist(tmp_path: Path) -> None:
    desc = _write_descriptor(
        tmp_path,
        "bindings.py",
        [
            {
                "uri": "proc://heyasa/backlog/observe/v1",
                "effects": ["read"],
                "advisory_permissions": ["assistant"],
            },
            {
                "uri": "proc://willman/projects/start/v1",
                "effects": ["write"],
                "advisory_permissions": ["assistant"],
                "proposal_only": True,
                "admission_owner": "willman",
                "version": "1.2.0",
            },
        ],
    )
    catalog = PolyglotUriCatalog()
    catalog.load_dockuri_registry(desc)
    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))

    with UrtClient(tmp_path / "state", source="fixture", repository="uritime/urtlog") as client:
        _seed_snapshot(client, _declarations())

        # Default fail-closed: excluded even when allowed_effects includes "write".
        default_rows = client.registry.decision_candidates(
            ctx, catalog, allowed_effects=frozenset({"pure", "read", "write"}),
        )
        assert [r["address"] for r in default_rows] == ["proc://heyasa/backlog/observe/v1"]
        assert default_rows[0]["metadata"]["candidate_class"] == "advisory_read"
        assert default_rows[0]["metadata"]["execution_allowed"] is False

        # Opt-in flag alone is still fail-closed if "write" is absent from allowed_effects.
        read_only_opt_in = client.registry.decision_candidates(
            ctx, catalog, allowed_effects=frozenset({"pure", "read"}), include_mutating_proposals=True,
        )
        assert [r["address"] for r in read_only_opt_in] == ["proc://heyasa/backlog/observe/v1"]

        # Only both opt-in AND explicit effect allowlist admit the mutating proposal.
        admitted = client.registry.decision_candidates(
            ctx, catalog, allowed_effects=frozenset({"pure", "read", "write"}), include_mutating_proposals=True,
        )
        assert [r["address"] for r in admitted] == [
            "proc://heyasa/backlog/observe/v1",
            "proc://willman/projects/start/v1",
        ]
        mut_meta = admitted[1]["metadata"]
        assert mut_meta["candidate_class"] == "mutating_proposal"
        assert mut_meta["proposal_only"] is True
        assert mut_meta["execution_allowed"] is False
        assert mut_meta["requires_owner_admission"] is True
        assert mut_meta["admission_owner"] == "willman"


def test_mutating_binding_validation_and_qualification_fail_closed(tmp_path: Path) -> None:
    bad_no_owner = _write_descriptor(
        tmp_path,
        "bad1.py",
        [{"uri": "proc://willman/projects/start/v1", "effects": ["write"], "advisory_permissions": ["assistant"], "proposal_only": True}],
    )
    with pytest.raises(ValueError, match="admission_owner"):
        PolyglotUriCatalog().load_dockuri_registry(bad_no_owner)

    bad_no_advisory_perms = _write_descriptor(
        tmp_path,
        "bad2.py",
        [{"uri": "proc://willman/projects/start/v1", "effects": ["write"], "proposal_only": True, "admission_owner": "willman"}],
    )
    with pytest.raises(ValueError, match="advisory_permissions"):
        PolyglotUriCatalog().load_dockuri_registry(bad_no_advisory_perms)

    bad_owner_without_flag = _write_descriptor(
        tmp_path,
        "bad3.py",
        [{"uri": "proc://willman/projects/start/v1", "effects": ["write"], "advisory_permissions": ["assistant"], "admission_owner": "willman"}],
    )
    with pytest.raises(ValueError, match="proposal_only"):
        PolyglotUriCatalog().load_dockuri_registry(bad_owner_without_flag)

    bad_bool = _write_descriptor(
        tmp_path,
        "bad4.py",
        [{"uri": "proc://willman/projects/start/v1", "effects": ["write"], "proposal_only": "yes"}],
    )
    with pytest.raises(ValueError, match="boolean"):
        PolyglotUriCatalog().load_dockuri_registry(bad_bool)

    ctx_assistant = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    ctx_guest = AccessContext("guest", roles=frozenset({"viewer"}), groups=frozenset())

    with UrtClient(tmp_path / "state", source="fixture", repository="uritime/urtlog") as client:
        _seed_snapshot(client, _declarations()[1:])

        # Executable binding without proposal_only=True must NEVER become a mutating proposal.
        exec_catalog = PolyglotUriCatalog()
        exec_catalog.register_python("proc://willman/projects/start/v1", lambda c, r: None, effects=("write",))
        assert client.registry.decision_candidates(
            ctx_assistant, exec_catalog, allowed_effects=frozenset({"write"}), include_mutating_proposals=True,
        ) == []

        # Effect mismatch (binding says read vs POA says write) -> excluded.
        mismatch_desc = _write_descriptor(
            tmp_path,
            "mismatch.py",
            [{
                "uri": "proc://willman/projects/start/v1",
                "effects": ["read"],
                "advisory_permissions": ["assistant"],
                "proposal_only": True,
                "admission_owner": "willman",
            }],
        )
        mismatch_catalog = PolyglotUriCatalog()
        mismatch_catalog.load_dockuri_registry(mismatch_desc)
        assert client.registry.decision_candidates(
            ctx_assistant, mismatch_catalog, allowed_effects=frozenset({"read", "write"}), include_mutating_proposals=True,
        ) == []

        # Disabled/revoked binding, missing entrypoint, and missing membership -> excluded.
        revoked_desc = _write_descriptor(
            tmp_path,
            "revoked.py",
            [{
                "uri": "proc://willman/projects/start/v1",
                "effects": ["write"],
                "advisory_permissions": ["assistant"],
                "proposal_only": True,
                "admission_owner": "willman",
                "status": "revoked",
            }],
        )
        revoked_catalog = PolyglotUriCatalog()
        revoked_catalog.load_dockuri_registry(revoked_desc)
        assert client.registry.decision_candidates(
            ctx_assistant, revoked_catalog, allowed_effects=frozenset({"write"}), include_mutating_proposals=True,
        ) == []

        valid_desc = _write_descriptor(
            tmp_path,
            "valid.py",
            [{
                "uri": "proc://willman/projects/start/v1",
                "effects": ["write"],
                "advisory_permissions": ["assistant"],
                "proposal_only": True,
                "admission_owner": "willman",
            }],
        )
        valid_catalog = PolyglotUriCatalog()
        valid_catalog.load_dockuri_registry(valid_desc)
        assert client.registry.decision_candidates(
            ctx_guest, valid_catalog, allowed_effects=frozenset({"write"}), include_mutating_proposals=True,
        ) == []

        # Security policy URI ACL denial -> excluded.
        deny_policy = SecurityPolicy(
            rules=(AclRule(target="uri", pattern="proc://willman/*", denied_principals=frozenset({"heyasa"})),)
        )
        with UrtClient(tmp_path / "acl_state", policy=deny_policy, source="fixture", repository="uritime/urtlog") as denied_client:
            _seed_snapshot(denied_client, _declarations()[1:])
            assert denied_client.registry.decision_candidates(
                ctx_assistant, valid_catalog, allowed_effects=frozenset({"write"}), include_mutating_proposals=True,
            ) == []


def test_proposal_only_bindings_never_resolve_or_execute(tmp_path: Path) -> None:
    desc = _write_descriptor(
        tmp_path,
        "mut.py",
        [{
            "uri": "proc://willman/projects/start/v1",
            "effects": ["write"],
            "advisory_permissions": ["assistant"],
            "proposal_only": True,
            "admission_owner": "willman",
        }],
    )
    catalog = PolyglotUriCatalog()
    catalog.load_dockuri_registry(desc)
    with pytest.raises(KeyError, match="advisory-only"):
        catalog.resolve("proc://willman/projects/start/v1", strict=True)

    # Also prove proposal_only=True without advisory_permissions refuses resolve().
    direct_catalog = PolyglotUriCatalog()
    direct_catalog.register(
        ResolvedCapability(
            uri="proc://willman/projects/direct/v1",
            runtime="dockuri",
            language="python",
            target="mut.py",
            effects=("write",),
            handler=lambda c, r: {"ran": True},
            proposal_only=True,
            admission_owner="willman",
        )
    )
    with pytest.raises(KeyError, match="advisory-only"):
        direct_catalog.resolve("proc://willman/projects/direct/v1", strict=True)

    # UrtExecutor must refuse execution even if allowed_effects permits "write".
    store = UrtLogStore(tmp_path / "exec_state")
    vault = UrnVault(tmp_path / "exec_state" / "vault", policy=store.policy)
    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    rec = parse_dsl_line(
        "PLAN URT(at=2020-01-01T00:00:00Z) "
        "URI(proc://willman/projects/start/v1) "
        "URN_IN() "
        "URN_OUT(urn:uritime:willman:start-out) "
        "STATUS(planned)",
        actor="heyasa",
        owner_principal="heyasa",
    )
    store.append(rec)
    executor = UrtExecutor(store, vault, catalog, allowed_effects=frozenset({"pure", "read", "write"}))
    report = executor.run_due(ctx, now_us=int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    assert report["executed"] == []
    assert len(report["failed"]) == 1
    assert report["failed"][0]["reason"] == "unregistered_capability"
    store.close()


def test_advisor_facade_and_poa_export_with_mutating_proposals(tmp_path: Path) -> None:
    desc = _write_descriptor(
        tmp_path,
        "both.py",
        [
            {
                "uri": "proc://heyasa/backlog/observe/v1",
                "effects": ["read"],
                "advisory_permissions": ["assistant"],
            },
            {
                "uri": "proc://willman/projects/start/v1",
                "effects": ["write"],
                "advisory_permissions": ["assistant"],
                "proposal_only": True,
                "admission_owner": "willman",
            },
        ],
    )
    catalog = PolyglotUriCatalog()
    catalog.load_dockuri_registry(desc)
    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))

    captured_prompts: list[dict[str, object]] = []

    def fake_d1(_origin: str, _path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
        captured_prompts.append(payload)
        opts = list(payload["questions"][0]["options"].keys())
        probs = {k: 0.05 for k in opts}
        probs["op_1"] = round(1.0 - 0.05 * (len(opts) - 1), 6)
        return {"probabilities": {"selected_operation": probs}}

    with UrtClient(tmp_path / "state", source="fixture", repository="uritime/urtlog") as client:
        _seed_snapshot(client, _declarations())

        default_export = client.registry.export_poa_registry(
            ctx, catalog=catalog, allowed_effects=frozenset({"pure", "read", "write"}),
        )
        assert [op["uri"] for op in default_export["operations"]] == ["proc://heyasa/backlog/observe/v1"]

        proposal_export = client.registry.export_poa_registry(
            ctx, catalog=catalog, allowed_effects=frozenset({"pure", "read", "write"}), include_mutating_proposals=True,
        )
        assert [op["uri"] for op in proposal_export["operations"]] == [
            "proc://heyasa/backlog/observe/v1",
            "proc://willman/projects/start/v1",
        ]
        mut_op = proposal_export["operations"][1]
        assert mut_op["candidate_class"] == "mutating_proposal"
        assert mut_op["proposal_only"] is True
        assert mut_op["requires_owner_admission"] is True
        assert mut_op["admission_owner"] == "willman"

        advisor = UrtDecisionAdvisor(
            client.store,
            client.registry,
            catalog=catalog,
            allowed_effects=frozenset({"pure", "read", "write"}),
            include_mutating_proposals=True,
            post_json=fake_d1,
        )
        verdict = advisor.decide_next_operation(ctx, "Start the next authorized willman project", repository="heyasa/willman")
        assert verdict["status"] == "proposed"
        assert verdict["reason"] == "advisory_proposal_requires_admission"
        assert verdict["advisory_only"] is True
        assert verdict["execution_allowed"] is False
        assert verdict["executed"] is False
        assert verdict["selected_uri"] == "proc://willman/projects/start/v1"
        assert verdict["selected_candidate_class"] == "mutating_proposal"
        assert verdict["selected_admission_owner"] == "willman"
        assert verdict["requires_owner_admission"] is True

        opt_label = captured_prompts[0]["questions"][0]["options"]["op_1"]
        assert "PROPOSAL-ONLY | owner=willman" in opt_label

        audit_rows = client.store.query(ctx, source="decision-d1", limit=5)
        assert len(audit_rows) == 1
        assert audit_rows[0]["metadata"]["candidate_class"] == "mutating_proposal"
        assert audit_rows[0]["metadata"]["admission_owner"] == "willman"

        # Pre-verdict re-verification catches catalog changes between model prompt and verdict.
        def revoke_during_d1(_origin: str, _path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
            client.registry.conn.execute("DELETE FROM poa_current")
            client.registry.conn.commit()
            return fake_d1(_origin, _path, payload, _timeout)

        advisor_revoked = UrtDecisionAdvisor(
            client.store,
            client.registry,
            catalog=catalog,
            allowed_effects=frozenset({"pure", "read", "write"}),
            include_mutating_proposals=True,
            post_json=revoke_during_d1,
        )
        changed = advisor_revoked.decide_next_operation(ctx, "Retry after catalog disappears")
        assert changed["status"] == "blocked"
        assert changed["reason"] == "registry_candidate_changed"
        assert changed["execution_allowed"] is False

        # UrtServiceFacade defaults fail-closed and forwards opt-in flag when enabled.
        _seed_snapshot(client, _declarations())
        facade_default = UrtServiceFacade(
            client.store, UrnVault(tmp_path / "state" / "vault", policy=client.store.policy),
            client.registry, catalog, advisory_effects=frozenset({"pure", "read", "write"}),
        )
        assert len(facade_default.poa_registry(ctx)["operations"]) == 1

        facade_opt_in = UrtServiceFacade(
            client.store, UrnVault(tmp_path / "state" / "vault", policy=client.store.policy),
            client.registry, catalog, advisory_effects=frozenset({"pure", "read", "write"}),
            include_mutating_proposals=True,
        )
        assert len(facade_opt_in.poa_registry(ctx)["operations"]) == 2


def test_cli_decide_d1_accepts_include_mutating_proposals_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    desc = _write_descriptor(
        tmp_path,
        "cli_mut.py",
        [{
            "uri": "proc://willman/projects/start/v1",
            "effects": ["write"],
            "advisory_permissions": ["assistant"],
            "proposal_only": True,
            "admission_owner": "willman",
        }],
    )
    state_dir = tmp_path / "cli_state"
    with UrtClient(state_dir, source="fixture", repository="uritime/urtlog") as client:
        _seed_snapshot(client, _declarations()[1:])

    def fake_post(origin: str, path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
        opts = list(payload["questions"][0]["options"].keys())
        probs = {k: 0.05 for k in opts}
        probs["op_0"] = round(1.0 - 0.05 * (len(opts) - 1), 6)
        return {"probabilities": {"selected_operation": probs}}

    real_advisor = UrtDecisionAdvisor

    def make_advisor(*args: object, **kwargs: object) -> UrtDecisionAdvisor:
        kwargs["post_json"] = fake_post
        return real_advisor(*args, **kwargs)  # type: ignore[arg-type]

    with mock.patch("urtlog.cli.UrtDecisionAdvisor", side_effect=make_advisor):
        rc = cli_main([
            "--state", str(state_dir), "--principal", "heyasa", "--role", "assistant",
            "decide-d1", "--dockuri-registry", str(desc), "--advisory-effects", "pure,read,write",
            "--include-mutating-proposals", "Run project start",
        ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["execution_allowed"] is False
    assert out["status"] == "proposed"
    assert out["selected_candidate_class"] == "mutating_proposal"
    assert out["selected_admission_owner"] == "willman"
    assert out["requires_owner_admission"] is True
