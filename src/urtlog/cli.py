"""Command-line interface for urtlog."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from .adapters import PolyglotUriCatalog, adapt_diagit_findings, adapt_monag_snapshot, adapt_reflex_analysis
from .dsl import parse_dsl_line, parse_utc_us
from .executor import UrtExecutor
from .security import AccessContext, UrnVault
from .store import UrtLogStore


def _ctx_from_args(args: argparse.Namespace) -> AccessContext:
    roles = frozenset(r.strip() for r in (args.role or []) if r.strip())
    return AccessContext(principal=args.principal, roles=roles, max_sensitivity=args.clearance)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="urtlog", description="URT/URI/URN temporal event DB & DSL CLI")
    parser.add_argument("--state", type=Path, default=Path(".urtlog"))
    parser.add_argument("--principal", default="heyasa")
    parser.add_argument("--role", action="append", default=[])
    parser.add_argument("--clearance", default="internal", choices=("public", "internal", "restricted", "secret"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_parse = sub.add_parser("append-dsl", help="Parse and append one LOG/PLAN DSL line")
    p_parse.add_argument("line")

    p_ing = sub.add_parser("ingest", help="Ingest native JSON from reflex, diagit, or monag")
    p_ing.add_argument("--source", required=True, choices=("reflex", "diagit", "monag"))
    p_ing.add_argument("--file", type=Path, required=True)

    p_q = sub.add_parser("query", help="Query events with multi-parameter filtering")
    p_q.add_argument("--kind", choices=("log", "intent"))
    p_q.add_argument("--source")
    p_q.add_argument("--repo")
    p_q.add_argument("--status")
    p_q.add_argument("--input-urn")
    p_q.add_argument("--output-urn")
    p_q.add_argument("--since")
    p_q.add_argument("--until")
    p_q.add_argument("--text")
    p_q.add_argument("--limit", type=int, default=50)

    p_lin = sub.add_parser("lineage", help="Trace backward/forward lineage of a data URN")
    p_lin.add_argument("urn")

    p_dag = sub.add_parser("plan-dag", help="Resolve planned DSL intents into topological DAG")
    p_dag.add_argument("--repo")

    p_brief = sub.add_parser("brief", help="Generate compact Heyasa temporal reasoning brief")
    p_brief.add_argument("--repo")
    p_brief.add_argument("--window-seconds", type=int, default=7200)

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

    args = parser.parse_args(argv)
    ctx = _ctx_from_args(args)

    with UrtLogStore(args.state) as store:
        if args.cmd == "append-dsl":
            rec = parse_dsl_line(args.line, actor=ctx.principal, owner_principal=ctx.principal)
            inserted = store.append(rec)
            print(json.dumps({"inserted": inserted, "event_id": rec.event_id, "dsl": rec.to_dsl()}, indent=2))
            return 0
        if args.cmd == "ingest":
            payload = json.loads(args.file.read_text(encoding="utf-8"))
            adapter = {"reflex": adapt_reflex_analysis, "diagit": adapt_diagit_findings, "monag": adapt_monag_snapshot}[args.source]
            count = store.append_many(adapter(payload))
            print(json.dumps({"source": args.source, "inserted": count}, indent=2))
            return 0
        if args.cmd == "query":
            rows = store.query(
                ctx,
                kind=args.kind,
                source=args.source,
                repository=args.repo,
                status=args.status,
                input_urn=args.input_urn,
                output_urn=args.output_urn,
                since_us=parse_utc_us(args.since) if args.since else None,
                until_us=parse_utc_us(args.until) if args.until else None,
                text_query=args.text,
                limit=args.limit,
            )
            print(json.dumps(rows, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "lineage":
            print(json.dumps(store.trace_lineage(args.urn, ctx), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "plan-dag":
            print(json.dumps(store.plan_dag(ctx, repository=args.repo), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "brief":
            now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
            print(json.dumps(store.heyasa_brief(ctx, now_us=now_us, window_seconds=args.window_seconds, repository=args.repo), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "vault-put":
            vault = UrnVault(args.state / "vault", policy=store.policy)
            ref = vault.put(
                args.urn,
                json.loads(args.json_payload),
                sensitivity=args.sensitivity,
                owner_principal=ctx.principal,
            )
            print(json.dumps(ref.to_dict(), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "run-due":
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
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report.get("ok") else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
