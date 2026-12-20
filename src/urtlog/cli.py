"""Command-line interface for urtlog."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.metadata
import json
from pathlib import Path
import sys
from typing import Any, Callable

from .adapters import (
    PolyglotUriCatalog,
    adapt_diagit_findings,
    adapt_heyasa_urievents_sqlite,
    adapt_monag_snapshot,
    adapt_reflex_analysis,
    adapt_willman_events_sqlite,
)
from .bridge_kernel import resolve_state_dir
from .decision import UrtDecisionAdvisor
from .dsl import parse_dsl_line, parse_utc_us
from .evaluation import (
    build_operation_evaluation,
    evaluate_circuit_breaker,
    executor_scorecard,
    record_operation_evaluation,
)
from .executor import UrtExecutor
from .poa_refresh import (
    DEFAULT_POA_REGISTRY_URLS,
    PoaRefreshConfig,
    _report_succeeded,
    refresh_poa_registry,
)
from .registry import UnifiedRegistry
from .security import AccessContext, UrnVault
from .server import UrtMcpServer, UrtServiceFacade, build_rest_server
from .cli_utils import add_configured_subparser
from .shell import configure_shell_parser, run_shell_command
from .store import UrtLogStore
from .table_view import configure_table_parser, run_table_command


def _ctx_from_args(args: argparse.Namespace) -> AccessContext:
    roles = frozenset(r.strip() for r in (args.role or []) if r.strip())
    groups = frozenset(g.strip() for g in (args.group or []) if g.strip())
    return AccessContext(principal=args.principal, roles=roles, groups=groups, max_sensitivity=args.clearance)


def _service_default_ctx(args: argparse.Namespace, ctx: AccessContext) -> AccessContext:
    """Apply assistant/ops defaults for daemon entry points unless roles or groups were given."""
    if args.role or args.group:
        return ctx
    return AccessContext(
        principal=ctx.principal,
        roles=frozenset({"assistant"}),
        groups=frozenset({"ops"}),
        max_sensitivity=ctx.max_sensitivity,
    )


def _advisory_catalog(args: argparse.Namespace) -> PolyglotUriCatalog:
    catalog = PolyglotUriCatalog()
    for path in args.dockuri_registry:
        catalog.load_dockuri_registry(path)
    return catalog


def _advisory_effects(args: argparse.Namespace) -> frozenset[str]:
    return frozenset(effect.strip() for effect in args.advisory_effects.split(",") if effect.strip())


def _add_advisory_catalog_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--refresh-poa-catalog", action="store_true", help="Refresh the trusted local POA snapshot")
    parser.add_argument("--dockuri-registry", type=Path, action="append", default=[], help="Load operator-trusted local bindings")
    parser.add_argument("--advisory-effects", default="pure,read,fs:read,docker:read,view:render", help="Comma-separated permitted read-only advisory effects")
    parser.add_argument("--explain-candidates", action="store_true", help="Report why registered declarations did not become decision candidates")
    parser.add_argument(
        "--include-mutating-proposals",
        action="store_true",
        default=False,
        help="Opt in to non-executing proposal-only mutating candidates bound to an admission owner",
    )


def _emit_json(payload: Any, *, ensure_ascii: bool = False) -> None:
    """Serialize payload as indented JSON to stdout."""
    print(json.dumps(payload, indent=2, ensure_ascii=ensure_ascii))


def _run_registry_import(args: argparse.Namespace, reg: UnifiedRegistry | None) -> tuple[dict[str, Any], int]:
    """Import POA sources, local PolyglotUriCatalog files, and wellmanifest MCP manifests."""
    poa_urls = [] if args.no_default_poa_urls else list(DEFAULT_POA_REGISTRY_URLS)
    poa_urls.extend(args.poa_url)
    run_poa = (not args.skip_catalog) or bool(poa_urls)
    catalog_loaders = (
        ("paxlet", args.paxlet_registry, lambda cat, p: cat.load_paxlet_registry(p)),
        ("dockuri", args.dockuri_registry, lambda cat, p: cat.load_dockuri_registry(p)),
        ("taskand", args.taskand_catalog, lambda cat, p: cat.load_taskand_catalog(p)),
    )
    has_local_catalog = any(paths for _, paths, _ in catalog_loaders)
    has_mcp = bool(args.mcp_registry)

    if not (run_poa or has_local_catalog or has_mcp):
        return (
            {
                "schema": "uritime.urtlog.registry-import/v1",
                "dry_run": bool(args.dry_run),
                "ok": False,
                "poa_refresh": None,
                "catalog_imported": 0,
                "mcp_imported": 0,
                "total_imported": 0,
                "errors": ["No import sources selected"],
            },
            1,
        )

    errors: list[str] = []
    poa_report = None
    poa_ok = True
    poa_imported = 0

    if run_poa:
        try:
            cfg = PoaRefreshConfig(
                refresh_catalog=not args.skip_catalog,
                source_urls=tuple(poa_urls),
                ttl_seconds=args.ttl_seconds,
                timeout_seconds=args.timeout,
                strict=args.strict,
                dry_run=args.dry_run,
            )
            poa_report = refresh_poa_registry(None if args.dry_run else reg, cfg)
            poa_ok = _report_succeeded(poa_report, cfg)
            poa_imported = sum(src.imported for src in poa_report.sources)
        except ValueError as exc:
            errors.append(str(exc))
            poa_ok = False

    catalog_imported = 0
    if has_local_catalog:
        catalog = PolyglotUriCatalog()
        for _, paths, loader in catalog_loaders:
            for path in paths:
                try:
                    loader(catalog, path)
                except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    errors.append(f"{path}: {type(exc).__name__}: {exc}")
        if catalog.list_uris():
            if args.dry_run:
                catalog_imported = len(catalog.list_uris())
            else:
                assert reg is not None
                catalog_imported = reg.import_catalog(catalog)

    mcp_imported = 0
    for path in args.mcp_registry:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("operations"), list):
                raise ValueError("MCP registry payload must be a JSON object with an 'operations' list")
            if args.dry_run:
                mcp_imported += sum(1 for op in payload["operations"] if isinstance(op, dict) and op.get("uri"))
            else:
                assert reg is not None
                mcp_imported += reg.import_wellmanifest_mcp_registry(payload)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            errors.append(f"{path}: {type(exc).__name__}: {exc}")

    total_imported = poa_imported + catalog_imported + mcp_imported
    overall_ok = poa_ok and not errors
    return (
        {
            "schema": "uritime.urtlog.registry-import/v1",
            "dry_run": bool(args.dry_run),
            "ok": overall_ok,
            "poa_refresh": poa_report.to_dict() if poa_report is not None else None,
            "catalog_imported": catalog_imported,
            "mcp_imported": mcp_imported,
            "total_imported": total_imported,
            "errors": errors,
        },
        0 if overall_ok else 1,
    )


def _resolve_version() -> str:
    try:
        return importlib.metadata.version("uritime-urtlog")
    except importlib.metadata.PackageNotFoundError:
        version_file = Path(__file__).resolve().parents[2] / "VERSION"
        if version_file.is_file():
            return version_file.read_text(encoding="utf-8").strip()
        return "0.0.0+unknown"


def _build_parser() -> argparse.ArgumentParser:
    """Build top-level urtlog CLI argument parser and register all subcommands."""
    parser = argparse.ArgumentParser(prog="urtlog", description="URT/URI/URN temporal event DB & DSL CLI")
    parser.add_argument("--version", action="version", version=f"%(prog)s {_resolve_version()}")
    parser.add_argument("--state", type=Path, default=resolve_state_dir() or Path(".urtlog"),
                        help="Journal directory (defaults to URTLOG_STATE_DIR, then .urtlog)")
    parser.add_argument("--principal", default="heyasa")
    parser.add_argument("--role", action="append", default=[])
    parser.add_argument("--group", action="append", default=[])
    parser.add_argument("--clearance", default="internal", choices=("public", "internal", "restricted", "secret"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_parse = sub.add_parser("append-dsl", help="Parse and append one LOG/PLAN DSL line")
    p_parse.add_argument("line")

    p_ing = sub.add_parser("ingest", help="Ingest native JSON/JSONL/SQLite from reflex, diagit, monag, autonom, shs, twinpilot, evops, heyasa, willman, koru, fixplesk, or supervisor")
    p_ing.add_argument("--advise-facts", action="store_true",
                       help="Ask local OQLLM on first evidenced dev/ops check.fact failure in a Reflex analysis")
    facts = sub.add_parser("ingest-facts", help="Read Reflex check observations (JSONL) from stdin and emit each receipt")
    facts.add_argument("--defer-advice", action="store_true",
                       help="Persist facts immediately and leave active failures for retry-facts under the same principal")
    p_retry = sub.add_parser("retry-facts", help="Retry pending OQLLM advisories for open check facts")
    p_retry.add_argument("--limit", type=int, choices=range(1, 101), metavar="1..100", default=20)
    p_ing.add_argument("--source", required=True, choices=("reflex", "diagit", "monag", "autonom", "shs", "twinpilot", "evops", "heyasa", "willman", "koru", "fixplesk", "supervisor"))
    p_ing.add_argument("--file", type=Path, required=True)
    p_ing.add_argument("--limit", type=int, default=1000)
    p_ing.add_argument("--location-ip6", default=None)

    p_q = sub.add_parser(
        "query",
        help="Query events with multi-parameter and prefix-family filtering",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Query URTLog events using exact O(log N) B-tree prefix-family filters "
            "or full-text search (--text).\n\n"
            "Text search semantics (--text / events_fts):\n"
            "  - Valid FTS5 boolean expressions (e.g. 'discovery NOT reopened') are preserved.\n"
            "  - Hyphenated identifiers (e.g. 'uritime-urtlog') are automatically quoted.\n"
            "  - URI-shaped or non-FTS syntax (e.g. 'proc://uribus/fleet') falls back to a quoted literal phrase.\n\n"
            "Prefix-family filtering vs literal text search:\n"
            "  - Use --op-prefix / --res-prefix / --time-prefix / --call-prefix for structural O(log N) B-tree range lookups.\n"
            "  - Use --text for full-text phrase or FTS5 matching across uri_raw, summary, repository, source, and urns."
        ),
        epilog=(
            "Examples:\n"
            "  urtlog query --op-prefix op/proc/uribus/\n"
            "  urtlog query --text proc://uribus/fleet\n"
            "  urtlog query --op-prefix op/proc/uribus/ --text 'discovery NOT reopened'"
        ),
    )
    p_q.add_argument("--kind", choices=("log", "intent"))
    p_q.add_argument("--source")
    p_q.add_argument("--repo")
    p_q.add_argument("--op-prefix", help="O(log N) B-tree operation path prefix, e.g. op/proc/uribus/")
    p_q.add_argument("--res-prefix", help="O(log N) B-tree resource path prefix, e.g. res/demo/")
    p_q.add_argument("--time-prefix", help="O(log N) B-tree time path prefix, e.g. t/2026/12/14/")
    p_q.add_argument("--call-prefix", help="O(log N) B-tree logic-tree call path prefix")
    p_q.add_argument("--stage")
    p_q.add_argument("--log-type")
    p_q.add_argument("--status")
    p_q.add_argument("--input-urn")
    p_q.add_argument("--output-urn")
    p_q.add_argument("--since")
    p_q.add_argument("--until")
    p_q.add_argument(
        "--text",
        help=(
            "FTS5 full-text query: preserves valid FTS boolean expressions, quotes hyphenated "
            "identifiers, and quotes URI-shaped strings like proc://uribus/fleet as literal phrases"
        ),
    )
    p_q.add_argument("--limit", type=int, default=50)

    p_tree = sub.add_parser("logic-tree", help="Render chronological Logic Tree in Time over prefix families")
    p_tree.add_argument("--call-prefix")
    p_tree.add_argument("--op-prefix")
    p_tree.add_argument("--res-prefix")
    p_tree.add_argument("--time-prefix")
    p_tree.add_argument("--repo")
    p_tree.add_argument("--ascii", action="store_true")
    p_tree.add_argument("--limit", type=int, default=200)

    p_cust = sub.add_parser("custody", help="Inspect full SOA/POA/URN chain of custody and access audit for a URN")
    p_cust.add_argument("urn")

    p_ins = sub.add_parser("insights", help="Summarize SOA/POA/URN access audit and group DENY hotspots")
    p_ins.add_argument("--deny-threshold", type=int, default=2)

    p_lin = sub.add_parser("lineage", help="Trace backward/forward lineage of a data URN")
    p_lin.add_argument("urn")

    p_dag = sub.add_parser("plan-dag", help="Resolve planned DSL intents into topological DAG")
    p_dag.add_argument("--repo")

    p_brief = sub.add_parser("brief", help="Generate compact Heyasa temporal reasoning brief")
    p_brief.add_argument("--repo")
    p_brief.add_argument("--window-seconds", type=int, default=7200)

    sub.add_parser("verify-chain", help="Recompute the tamper-evident event hash chain (archives + live store)")
    p_anc = sub.add_parser("chain-anchor-orphans", help="Anchor orphaned pre-retention event_chain links (dry-run default)")
    p_anc.add_argument("--apply", action="store_true")
    p_alt = sub.add_parser("health-alerts", help="Inspect URTLog failures, stuck jobs, and unsettled UriBus plans")
    p_alt.add_argument("--max-eval-failed", type=int, default=50)
    p_alt.add_argument("--max-willman-failed", type=int, default=1)
    p_alt.add_argument("--max-heyasa-started", type=int, default=5)
    p_alt.add_argument("--max-unsettled-plans", type=int, default=50)
    p_alt.add_argument("--location-ip6", default=None)
    p_alt.add_argument("--no-fail", action="store_true")

    p_put = sub.add_parser("vault-put", help="Store a JSON/text payload in the content-addressed URN vault")
    p_put.add_argument("urn")
    p_put.add_argument("--json", dest="json_payload", required=True)
    p_put.add_argument("--sensitivity", default="internal", choices=("public", "internal", "restricted", "secret"))

    p_run = sub.add_parser("run-due", help="Execute due PLAN statements using loaded paxlet/dockuri/taskand catalogs")
    p_run.add_argument("--now", help="RFC3339 execution timestamp (defaults to current UTC)")
    p_run.add_argument("--repo")
    p_run.add_argument("--paxlet-registry", type=Path, action="append", default=[])
    p_run.add_argument("--dockuri-registry", type=Path, action="append", default=[])
    p_run.add_argument("--taskand-catalog", type=Path, action="append", default=[])
    p_run.add_argument("--allow-effects", default="pure,read")

    p_reg = sub.add_parser("registry-search", help="Search unified URI/URL/URN registry via prefix families")
    p_reg.add_argument("--kind", choices=("uri", "url", "urn"))
    p_reg.add_argument("--prefix")
    p_reg.add_argument("--system")
    p_reg.add_argument("--query")
    p_reg.add_argument("--import-poa-url")
    p_reg.add_argument("--refresh-poa-catalog", action="store_true")
    p_reg.add_argument("--limit", type=int, default=32)

    p_rax = sub.add_parser(
        "registry-export",
        help="Export the unified registry as wellmanifest.resource-access-catalog/v1 (evidence only)",
    )
    p_rax.add_argument("--format", choices=("resource-access",), default="resource-access")
    p_rax.add_argument("--limit", type=int, default=256)
    p_rax.add_argument("--output", type=Path, help="Write the catalog to this file instead of stdout")
    _add_advisory_catalog_options(p_rax)

    p_imp = sub.add_parser(
        "registry-import",
        help="Import POA registries, local catalogs, and wellmanifest MCP registries into UnifiedRegistry",
    )
    p_imp.add_argument("--poa-url", action="append", default=[], help="Loopback /v1/poa/registry source URL")
    p_imp.add_argument("--no-default-poa-urls", action="store_true", help="Omit default :11437/:8780 POA URLs")
    p_imp.add_argument("--skip-catalog", action="store_true", help="Skip verified /v1/poa/catalog snapshot refresh")
    p_imp.add_argument("--paxlet-registry", type=Path, action="append", default=[], help="Local Paxlet registry JSON")
    p_imp.add_argument("--dockuri-registry", type=Path, action="append", default=[], help="Local DockURI registry JSON/SQLite")
    p_imp.add_argument("--taskand-catalog", type=Path, action="append", default=[], help="Local Taskand proc-catalog JSON")
    p_imp.add_argument("--mcp-registry", type=Path, action="append", default=[], help="Local wellmanifest.mcp/registry/v1 JSON")
    p_imp.add_argument("--ttl-seconds", type=int, default=300, help="Discovery entry TTL in seconds (30..3600)")
    p_imp.add_argument("--timeout", type=float, default=5.0, help="Per-request HTTP timeout in seconds")
    p_imp.add_argument("--dry-run", action="store_true", help="Validate and count sources without creating state files")
    p_imp.add_argument("--strict", action="store_true", help="Fail if any POA source or catalog refresh fails")

    p_dec = sub.add_parser("decide-d1", help="Invoke local Liquid AI D1 (d1:2b/d1-ultra) over live URTLog + Registry")
    p_dec.add_argument("goal")
    p_dec.add_argument("--model", help="Decision model (default: URTLOG_D1_MODEL or d1:2b)")
    p_dec.add_argument("--transport", default="oqllm", choices=("oqllm", "ollama-systemone"))
    p_dec.add_argument("--base-url")
    p_dec.add_argument("--repo")
    p_dec.add_argument("--op-prefix")
    p_dec.add_argument("--import-poa-url")
    _add_advisory_catalog_options(p_dec)

    p_std = sub.add_parser("decide-standards",
                           help="Record wellmanifest standards decisions from `wellman advise`; optional D1 review choice")
    p_std.add_argument("--repo", required=True, type=Path, help="Repository checkout to advise")
    p_std.add_argument("--wellman", default="wellman", help="Installed Wellmanifest runtime executable")
    p_std.add_argument("--no-d1", action="store_true", help="Record rule decisions only")
    p_std.add_argument("--d1-url", help="Loopback oqllm origin for /v1/decide (default: URTLOG_OQLLM_URL)")
    p_std.add_argument("--d1-timeout", type=float, default=120.0, help="Seconds per D1 review (max 300)")

    p_rest = sub.add_parser("serve-rest", help="Serve loopback REST API (/v1/poa/registry, /v1/logic-tree, /v1/decide)")
    _add_advisory_catalog_options(p_rest)
    p_rest.add_argument("--host", default="127.0.0.1")
    p_rest.add_argument("--port", type=int, default=18799)

    p_mcp = sub.add_parser("serve-mcp", help="Serve JSON-RPC 2.0 MCP over stdio (wellmanifest/mcp compatible)")
    _add_advisory_catalog_options(p_mcp)

    p_eval_rec = sub.add_parser("eval-record", help="Record closed-loop operation evaluation into URTLog")
    p_eval_rec.add_argument("--subject-event-id", required=True)
    p_eval_rec.add_argument("--target-urn", required=True)
    p_eval_rec.add_argument("--outcome", required=True, choices=("succeeded", "failed", "blocked", "canceled"))
    p_eval_rec.add_argument("--executor", required=True)
    p_eval_rec.add_argument("--duration-ms", type=float, default=0.0)
    p_eval_rec.add_argument("--progress-delta", type=int, default=0)
    p_eval_rec.add_argument("--dirty", action="store_true", help="Mark post-operation checkout/lease state dirty")
    p_eval_rec.add_argument("--diagnosis-accurate", choices=("true", "false"), default=None)
    p_eval_rec.add_argument("--reason-code", default="")
    p_eval_rec.add_argument("--detail", default="")
    p_eval_rec.add_argument("--repo", "--repository", dest="repo")

    p_eval_brk = sub.add_parser("eval-breaker", help="Evaluate per-target failure circuit-breaker from URTLog")
    p_eval_brk.add_argument("--target-urn", required=True)
    p_eval_brk.add_argument("--repo", "--repository", dest="repo")
    p_eval_brk.add_argument("--max-repeats", type=int, default=2)
    p_eval_brk.add_argument("--window-seconds", type=int, default=86400)

    p_eval_sc = sub.add_parser("eval-scorecard", help="Compute ranked executor scorecard from URTLog evaluations")
    p_eval_sc.add_argument("--repo", "--repository", dest="repo")
    p_eval_sc.add_argument("--window-seconds", type=int, default=86400)

    p_ubus = sub.add_parser("uribus", help="Inspect, invoke, or recover unified UriBus operations")
    p_ubus.add_argument("action", choices=("status", "call", "recover"))
    p_ubus.add_argument("--uri", help="Process URI for action=call")
    p_ubus.add_argument("--args-json", default="{}", help="JSON arguments object for action=call")
    p_ubus.add_argument("--tenant", default="default")
    p_ubus.add_argument("--idempotency-key")
    p_ubus.add_argument("--plan-only", action="store_true")
    p_ubus.add_argument("--reexecute", action="store_true")
    p_ubus.add_argument("--limit", type=int, default=200)

    add_configured_subparser(
        sub,
        "table",
        "Render a live real-time URTLog event table (Line 1: addresses, Line 2: width-clamped values)",
        configure_table_parser,
    )
    add_configured_subparser(
        sub,
        "shell",
        "Start interactive URTLog CLI shell REPL (table, tail, query, tree, custody, registry, ...)",
        configure_shell_parser,
    )
    return parser


def _cmd_registry_import(args: argparse.Namespace) -> int:
    """Execute ``registry-import`` in dry-run mode or inside store/registry contexts."""
    if args.dry_run:
        report, code = _run_registry_import(args, None)
        _emit_json(report)
        return code
    with UrtLogStore(args.state) as store:
        with UnifiedRegistry(args.state, policy=store.policy) as reg:
            report, code = _run_registry_import(args, reg)
            _emit_json(report)
            return code


def _ingest_sqlite_or_ops(args: argparse.Namespace, store: UrtLogStore, ctx: AccessContext) -> int | None:
    """Ingest SQLite or ops JSONL sources; return None when source uses another path."""
    if args.source == "heyasa":
        return store.append_many(adapt_heyasa_urievents_sqlite(args.file, limit=args.limit))
    if args.source == "willman":
        return store.append_many(adapt_willman_events_sqlite(args.file, limit=args.limit))
    if args.source in ("koru", "fixplesk", "supervisor"):
        from .ops_ingest import adapt_fixplesk_uribus_jsonl, adapt_koru_events_jsonl, adapt_supervisor_events_jsonl

        adapters = {
            "koru": adapt_koru_events_jsonl,
            "fixplesk": adapt_fixplesk_uribus_jsonl,
            "supervisor": adapt_supervisor_events_jsonl,
        }
        return store.append_many(
            adapters[args.source](
                args.file,
                principal=ctx.principal,
                location_ip6=args.location_ip6,
                limit=args.limit,
            )
        )
    return None


def _ingest_evops_file(args: argparse.Namespace, store: UrtLogStore, ctx: AccessContext) -> int:
    """Ingest EvOps SQLite DB or JSON/JSONL records into the store."""
    from .mesh_comm import adapt_evops_records, adapt_evops_sqlite

    if args.file.read_bytes()[:16] == b"SQLite format 3\x00":
        evops_rows = adapt_evops_sqlite(args.file, limit=args.limit, principal=ctx.principal)
    else:
        raw_text = args.file.read_text(encoding="utf-8")
        try:
            parsed_payload: Any = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed_payload = raw_text
        evops_rows = adapt_evops_records(parsed_payload, principal=ctx.principal)[: args.limit]
    return store.append_many(evops_rows)


def _ingest_json_source(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    parser: argparse.ArgumentParser,
) -> tuple[int, list[Any]]:
    """Ingest JSON-encoded analysis or snapshot payloads for non-SQLite/non-evops sources."""
    payload = json.loads(args.file.read_text(encoding="utf-8"))
    if args.source == "autonom":
        from .autonom import adapt_autonom_cycle

        return store.append_many(adapt_autonom_cycle(payload, principal=ctx.principal)), []
    if args.source == "shs":
        from .shs_twinpilot import adapt_shs_incidents

        return store.append_many(adapt_shs_incidents(payload, principal=ctx.principal)), []
    if args.source == "twinpilot":
        from .shs_twinpilot import adapt_twinpilot_observations

        return store.append_many(adapt_twinpilot_observations(payload, principal=ctx.principal)), []
    if args.advise_facts:
        from .facts import ingest_analysis_facts

        if not isinstance(payload, dict) or payload.get("schema") != "reflex.analysis/v1":
            parser.error("--advise-facts requires reflex.analysis/v1")
        return ingest_analysis_facts(store, payload, principal=ctx.principal)
    adapters = {
        "reflex": adapt_reflex_analysis,
        "diagit": adapt_diagit_findings,
        "monag": adapt_monag_snapshot,
    }
    return store.append_many(adapters[args.source](payload)), []


def _cmd_append_dsl(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    rec = parse_dsl_line(args.line, actor=ctx.principal, owner_principal=ctx.principal)
    inserted = store.append(rec)
    _emit_json({"inserted": inserted, "event_id": rec.event_id, "dsl": rec.to_dsl()}, ensure_ascii=True)
    return 0


def _cmd_ingest_facts(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .facts import stream_facts

    return stream_facts(store, sys.stdin, sys.stdout, principal=ctx.principal, defer_advice=args.defer_advice)


def _cmd_retry_facts(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .facts import retry_facts

    results = retry_facts(store, principal=ctx.principal, limit=args.limit)
    _emit_json({"facts": results}, ensure_ascii=True)
    return int(any("error" in r or r.get("advice") in {"pending", "blocked"} for r in results))


def _cmd_ingest(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    parser: argparse.ArgumentParser,
) -> int:
    """Handle the ``ingest`` subcommand across SQLite, EvOps, and JSON adapters."""
    if args.advise_facts and args.source != "reflex":
        parser.error("--advise-facts requires --source reflex")
    results: list[Any] = []
    count = _ingest_sqlite_or_ops(args, store, ctx)
    if count is None:
        if args.source == "evops":
            count = _ingest_evops_file(args, store, ctx)
        else:
            count, results = _ingest_json_source(args, store, ctx, parser)
    report: dict[str, Any] = {"source": args.source, "inserted": count}
    if args.advise_facts:
        report["facts"] = results
    _emit_json(report, ensure_ascii=True)
    return int(any("error" in r or r.get("advice") == "pending" for r in results))


def _cmd_query(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    rows = store.query(
        ctx,
        kind=args.kind,
        source=args.source,
        repository=args.repo,
        op_prefix=args.op_prefix,
        res_prefix=args.res_prefix,
        time_prefix=args.time_prefix,
        call_prefix=args.call_prefix,
        stage=args.stage,
        log_type=args.log_type,
        status=args.status,
        input_urn=args.input_urn,
        output_urn=args.output_urn,
        since_us=parse_utc_us(args.since) if args.since else None,
        until_us=parse_utc_us(args.until) if args.until else None,
        text_query=args.text,
        limit=args.limit,
    )
    _emit_json(rows)
    return 0


def _cmd_table(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    return run_table_command(args, store, ctx)


def _cmd_shell(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    return run_shell_command(args, store, ctx)


def _cmd_logic_tree(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    tree = store.logic_tree(
        ctx,
        call_prefix=args.call_prefix,
        op_prefix=args.op_prefix,
        res_prefix=args.res_prefix,
        time_prefix=args.time_prefix,
        repository=args.repo,
        limit=args.limit,
    )
    if args.ascii:
        print(tree["ascii"])
    else:
        _emit_json(tree)
    return 0


def _cmd_custody(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    _emit_json(store.custody_chain(args.urn, ctx))
    return 0


def _cmd_insights(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    _emit_json(store.access_insights(ctx, deny_threshold=args.deny_threshold))
    return 0


def _cmd_lineage(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    _emit_json(store.trace_lineage(args.urn, ctx))
    return 0


def _cmd_plan_dag(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    _emit_json(store.plan_dag(ctx, repository=args.repo))
    return 0


def _cmd_verify_chain(
    _args: argparse.Namespace,
    store: UrtLogStore,
    _ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    report = store.verify_chain()
    _emit_json(report)
    return 0 if report["ok"] else 1


def _cmd_chain_anchor_orphans(
    args: argparse.Namespace,
    store: UrtLogStore,
    _ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .ops_ingest import anchor_store_orphans

    _emit_json(anchor_store_orphans(store, dry_run=not args.apply))
    return 0


def _cmd_health_alerts(
    args: argparse.Namespace,
    store: UrtLogStore,
    _ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .ops_ingest import collect_store_health_alerts

    report = collect_store_health_alerts(
        store,
        max_eval_failed=args.max_eval_failed,
        max_willman_failed=args.max_willman_failed,
        max_heyasa_started=args.max_heyasa_started,
        max_unsettled_plans=args.max_unsettled_plans,
        location_ip6=args.location_ip6,
    )
    _emit_json(report)
    return 0 if (report["ok"] or args.no_fail) else 2


def _cmd_brief(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    _emit_json(store.heyasa_brief(ctx, now_us=now_us, window_seconds=args.window_seconds, repository=args.repo))
    return 0


def _cmd_eval_record(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    diag = None if args.diagnosis_accurate is None else (args.diagnosis_accurate == "true")
    ev = build_operation_evaluation(
        subject_event_id=args.subject_event_id,
        target_urn=args.target_urn,
        outcome=args.outcome,
        executor=args.executor,
        duration_ms=args.duration_ms,
        progress_delta=args.progress_delta,
        state_clean=not args.dirty,
        diagnosis_accurate=diag,
        reason_code=args.reason_code,
        detail=args.detail,
        repository=args.repo,
    )
    rec = record_operation_evaluation(store, ev, owner_principal=ctx.principal, actor=ctx.principal)
    _emit_json({"recorded": True, "event_id": rec.event_id, "evaluation": ev.to_dict()})
    return 0


def _cmd_eval_breaker(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    res = evaluate_circuit_breaker(
        store,
        ctx,
        target_urn=args.target_urn,
        repository=args.repo,
        max_zero_progress_repeats=args.max_repeats,
        window_seconds=args.window_seconds,
    )
    _emit_json(res)
    return 0


def _cmd_eval_scorecard(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    _emit_json(executor_scorecard(store, ctx, repository=args.repo, window_seconds=args.window_seconds))
    return 0


def _cmd_uribus(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    parser: argparse.ArgumentParser,
) -> int:
    from .uribus import UriBus

    bus = UriBus(store, tenant=args.tenant)
    bus.register_handler(
        "proc://uribus/system/ping",
        lambda payload, env: {"pong": True, "node": bus.node_id, "echo": payload},
    )
    if args.action == "status":
        _emit_json(bus.status())
        return 0
    if args.action == "call":
        if not args.uri:
            parser.error("uribus call requires --uri")
        res = bus.call(
            args.uri,
            json.loads(args.args_json),
            actor=ctx.principal,
            roles=ctx.roles,
            tenant=args.tenant,
            idempotency_key=args.idempotency_key,
            plan_only=args.plan_only,
        )
        _emit_json(res)
        return 0 if res.get("ok") else 1
    _emit_json(
        bus.recover_unsettled_plans(
            ctx,
            tenant=args.tenant,
            reexecute=args.reexecute,
            limit=args.limit,
        )
    )
    return 0


def _cmd_vault_put(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    vault = UrnVault(args.state / "vault", policy=store.policy)
    ref = vault.put(
        args.urn,
        json.loads(args.json_payload),
        sensitivity=args.sensitivity,
        owner_principal=ctx.principal,
    )
    _emit_json(ref.to_dict())
    return 0


def _cmd_run_due(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    vault = UrnVault(args.state / "vault", policy=store.policy)
    catalog = PolyglotUriCatalog()
    for p in args.paxlet_registry:
        catalog.load_paxlet_registry(p)
    for p in args.dockuri_registry:
        catalog.load_dockuri_registry(p)
    for p in args.taskand_catalog:
        catalog.load_taskand_catalog(p)
    effects = frozenset(e.strip().lower() for e in args.allow_effects.split(",") if e.strip())
    now_us = parse_utc_us(args.now) if args.now else int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    executor = UrtExecutor(store, vault, catalog, allowed_effects=effects)
    report = executor.run_due(ctx, now_us=now_us, repository=args.repo)
    _emit_json(report)
    return 0 if report.get("ok") else 1


def _cmd_registry_search(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    with UnifiedRegistry(args.state, policy=store.policy) as reg:
        if args.refresh_poa_catalog:
            reg.refresh_poa_catalog()
        if args.import_poa_url:
            reg.import_poa_registry_url(args.import_poa_url)
        reg.sync_from_store_and_vault(store, UrnVault(args.state / "vault", policy=store.policy))
        items = reg.search(ctx, kind=args.kind, prefix=args.prefix, system=args.system, text=args.query, limit=args.limit)
        _emit_json({"count": len(items), "items": items})
        return 0


def _cmd_registry_export(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .resource_access import export_resource_access_catalog

    skipped: dict[str, int] = {}
    with UnifiedRegistry(args.state, policy=store.policy) as reg:
        if args.refresh_poa_catalog:
            reg.refresh_poa_catalog()
        document = export_resource_access_catalog(
            reg,
            ctx,
            catalog=_advisory_catalog(args),
            allowed_effects=_advisory_effects(args),
            limit=args.limit,
            skipped_out=skipped,
        )
    text = json.dumps(document, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(json.dumps({"resources": len(document["resources"]), "skipped": skipped}), file=sys.stderr)
    return 0


def _cmd_decide_standards(
    args: argparse.Namespace,
    store: UrtLogStore,
    _ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    from .standards import decide_standards

    res = decide_standards(
        store,
        args.state,
        args.repo,
        use_d1=not args.no_d1,
        wellman=args.wellman,
        d1_origin=args.d1_url,
        d1_timeout=max(1.0, min(args.d1_timeout, 300.0)),
    )
    _emit_json(res)
    return 0


def _cmd_decide_d1(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    with UnifiedRegistry(args.state, policy=store.policy) as reg:
        if args.import_poa_url:
            reg.import_poa_registry_url(args.import_poa_url)
        reg.sync_from_store_and_vault(store, UrnVault(args.state / "vault", policy=store.policy))
        if args.refresh_poa_catalog:
            reg.refresh_poa_catalog()
        advisor = UrtDecisionAdvisor(
            store,
            reg,
            catalog=_advisory_catalog(args),
            allowed_effects=_advisory_effects(args),
            include_mutating_proposals=args.include_mutating_proposals,
            model=args.model,
            transport=args.transport,
            base_url=args.base_url,
        )
        res_diag: dict[str, Any] = {}
        if args.explain_candidates:
            res_diag = reg.candidate_diagnostics(
                ctx,
                _advisory_catalog(args),
                allowed_effects=_advisory_effects(args),
                include_mutating_proposals=args.include_mutating_proposals,
                prefix=args.op_prefix,
            )
        res = advisor.decide_next_operation(ctx, args.goal, repository=args.repo, op_prefix=args.op_prefix)
        if args.explain_candidates:
            res["candidate_diagnostics"] = res_diag.get("counts", res_diag)
            res["candidate_samples"] = res_diag.get("samples", {})
        _emit_json(res)
        return 0


def _cmd_serve_rest(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    with UnifiedRegistry(args.state, policy=store.policy) as reg:
        if args.refresh_poa_catalog:
            reg.refresh_poa_catalog()
        facade = UrtServiceFacade(
            store,
            UrnVault(args.state / "vault", policy=store.policy),
            reg,
            _advisory_catalog(args),
            advisory_effects=_advisory_effects(args),
            include_mutating_proposals=args.include_mutating_proposals,
        )
        srv = build_rest_server(facade, host=args.host, port=args.port, default_ctx=_service_default_ctx(args, ctx))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0


def _cmd_serve_mcp(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    _parser: argparse.ArgumentParser,
) -> int:
    with UnifiedRegistry(args.state, policy=store.policy) as reg:
        if args.refresh_poa_catalog:
            reg.refresh_poa_catalog()
        facade = UrtServiceFacade(
            store,
            UrnVault(args.state / "vault", policy=store.policy),
            reg,
            _advisory_catalog(args),
            advisory_effects=_advisory_effects(args),
            include_mutating_proposals=args.include_mutating_proposals,
        )
        UrtMcpServer(facade, _service_default_ctx(args, ctx)).serve_stdio()
        return 0


_STORE_COMMAND_HANDLERS: dict[
    str,
    Callable[[argparse.Namespace, UrtLogStore, AccessContext, argparse.ArgumentParser], int],
] = {
    "append-dsl": _cmd_append_dsl,
    "ingest-facts": _cmd_ingest_facts,
    "retry-facts": _cmd_retry_facts,
    "ingest": _cmd_ingest,
    "query": _cmd_query,
    "table": _cmd_table,
    "shell": _cmd_shell,
    "logic-tree": _cmd_logic_tree,
    "custody": _cmd_custody,
    "insights": _cmd_insights,
    "lineage": _cmd_lineage,
    "plan-dag": _cmd_plan_dag,
    "verify-chain": _cmd_verify_chain,
    "chain-anchor-orphans": _cmd_chain_anchor_orphans,
    "health-alerts": _cmd_health_alerts,
    "brief": _cmd_brief,
    "eval-record": _cmd_eval_record,
    "eval-breaker": _cmd_eval_breaker,
    "eval-scorecard": _cmd_eval_scorecard,
    "uribus": _cmd_uribus,
    "vault-put": _cmd_vault_put,
    "run-due": _cmd_run_due,
    "registry-search": _cmd_registry_search,
    "registry-export": _cmd_registry_export,
    "decide-standards": _cmd_decide_standards,
    "decide-d1": _cmd_decide_d1,
    "serve-rest": _cmd_serve_rest,
    "serve-mcp": _cmd_serve_mcp,
}


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested urtlog subcommand."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    ctx = _ctx_from_args(args)

    if args.cmd == "registry-import":
        return _cmd_registry_import(args)

    handler = _STORE_COMMAND_HANDLERS.get(args.cmd)
    if handler is None:
        return 1
    with UrtLogStore(args.state) as store:
        return handler(args, store, ctx, parser)


def main_mcp() -> int:
    if "--version" in sys.argv[1:]:
        return main(["--version"])
    return main(["serve-mcp"])


def main_rest() -> int:
    if "--version" in sys.argv[1:]:
        return main(["--version"])
    return main(["serve-rest"])


if __name__ == "__main__":
    raise SystemExit(main())
