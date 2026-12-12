"""Interactive CLI REPL shell (`urtlog shell`) over a local URTLog journal and registry."""
from __future__ import annotations

import argparse
import cmd
from datetime import datetime, timezone
import json
from pathlib import Path
import shlex
import sys
from typing import Any, NoReturn, TextIO

from .bridge_kernel import resolve_state_dir
from .dsl import parse_dsl_line, parse_utc_us
from .registry import UnifiedRegistry
from .security import AccessContext, UrnVault
from .store import UrtLogStore
from .cli_utils import add_configured_subparser
from .table_view import TableFilter, configure_table_parser, filter_from_args, resolve_terminal_width, stream_event_table


class _ShellUsageError(Exception):
    """Raised on bad shell command syntax or `--help` without exiting the REPL."""


class _ShellArgumentParser(argparse.ArgumentParser):
    """Non-terminating ArgumentParser suitable for interactive shell commands."""

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        raise _ShellUsageError(message or "")

    def error(self, message: str) -> NoReturn:
        raise _ShellUsageError(f"{message}\n{self.format_usage().rstrip()}")


def _parse_bool(value: str) -> bool:
    low = value.strip().lower()
    if low in {"1", "true", "on", "yes"}:
        return True
    if low in {"0", "false", "off", "no"}:
        return False
    raise ValueError(f"expected boolean value (on/off/true/false), got: {value!r}")


def _add_query_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--kind", choices=("log", "intent", "template", "trigger", "sensor"))
    parser.add_argument("--source")
    parser.add_argument("--repo")
    parser.add_argument("--op-prefix")
    parser.add_argument("--res-prefix")
    parser.add_argument("--time-prefix")
    parser.add_argument("--call-prefix")
    parser.add_argument("--stage")
    parser.add_argument("--log-type")
    parser.add_argument("--status")
    parser.add_argument("--input-urn")
    parser.add_argument("--output-urn")
    parser.add_argument("--since")
    parser.add_argument("--until")
    parser.add_argument("--text")


class UrtShell(cmd.Cmd):
    """Interactive URTLog CLI shell backed by an active ``UrtLogStore`` and ``AccessContext``."""

    intro = "URTLog interactive shell. Type 'help' for commands, 'table --once' or 'tail' for events, 'quit' to exit."

    def __init__(
        self,
        store: UrtLogStore,
        ctx: AccessContext,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        width: int | None = None,
        limit: int = 20,
        interval: float = 0.5,
        ascii_mode: bool = False,
        no_color: bool = False,
    ) -> None:
        super().__init__(stdin=stdin, stdout=stdout)
        if stdin is not None:
            self.use_rawinput = False
        self.store = store
        self.ctx = ctx
        self.stderr = stderr if stderr is not None else sys.stderr
        self.width = int(width) if width is not None else None
        self.limit = max(1, int(limit))
        self.interval = max(0.05, float(interval))
        self.ascii_mode = bool(ascii_mode)
        self.no_color = bool(no_color)
        self.last_error = False
        self.prompt = f"urtlog[{ctx.principal}]> "

    def _err(self, message: str) -> None:
        self.last_error = True
        self.stderr.write(f"error: {message.rstrip()}\n")
        self.stderr.flush()

    def _print_json(self, obj: Any) -> None:
        self.stdout.write(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")
        self.stdout.flush()

    def _split_tokens(self, arg: str) -> list[str]:
        return shlex.split(arg)

    def _parse_args(self, prog: str, parser_setup: Any, arg: str) -> argparse.Namespace | None:
        parser = _ShellArgumentParser(prog=prog, add_help=True)
        parser_setup(parser)
        try:
            tokens = self._split_tokens(arg)
            return parser.parse_args(tokens)
        except ValueError as exc:
            self._err(str(exc))
            return None
        except _ShellUsageError as exc:
            msg = str(exc).strip()
            if msg:
                self._err(msg)
            return None

    def emptyline(self) -> bool:
        return False

    def precmd(self, line: str) -> str:
        self.last_error = False
        stripped = line.strip()
        if stripped.startswith("logic-tree"):
            return "tree" + stripped[len("logic-tree"):]
        if stripped.startswith("plan-dag"):
            return "plan_dag" + stripped[len("plan-dag"):]
        if stripped.startswith("verify-chain"):
            return "verify_chain" + stripped[len("verify-chain"):]
        if stripped.startswith("stats"):
            return "status" + stripped[len("stats"):]
        return line

    def default(self, line: str) -> bool:
        self._err(f"unknown command: {line.strip()} (type 'help' for available commands)")
        return False

    def run_commands(self, commands: list[str]) -> int:
        """Execute a deterministic sequence of shell commands and return 0/1."""
        had_error = False
        for raw in commands:
            for line in raw.splitlines():
                cmd_line = line.strip()
                if not cmd_line or cmd_line.startswith("#"):
                    continue
                stop = self.onecmd(self.precmd(cmd_line))
                if self.last_error:
                    had_error = True
                if stop:
                    return 1 if had_error else 0
        return 1 if had_error else 0

    def do_table(self, arg: str) -> bool:
        """Stream live two-line URTLog events (`table [--once] [--limit N] [filters...]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            configure_table_parser(p)
            p.set_defaults(
                limit=self.limit,
                interval=self.interval,
                width=self.width,
                ascii=self.ascii_mode,
                no_color=self.no_color,
            )

        args = self._parse_args("table", setup, arg)
        if args is None:
            return False
        try:
            stream_event_table(
                self.store,
                self.ctx,
                filters=filter_from_args(args),
                after_seq=args.after_seq,
                limit=args.limit,
                follow=bool(args.follow),
                interval=args.interval,
                width=args.width,
                ascii_mode=bool(args.ascii),
                use_color=False if args.no_color else None,
                json_output=bool(args.json_output),
                out=self.stdout,
            )
        except KeyboardInterrupt:
            self.stdout.write("\n[table stream stopped]\n")
            self.stdout.flush()
        except ValueError as exc:
            self._err(str(exc))
        return False

    def do_tail(self, arg: str) -> bool:
        """Show last N events once in two-line URTLog table format (`tail [N] [filters...]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("count", nargs="?", type=int, default=None, help="Optional number of events to display")
            configure_table_parser(p)
            p.set_defaults(
                follow=False,
                limit=self.limit,
                interval=self.interval,
                width=self.width,
                ascii=self.ascii_mode,
                no_color=self.no_color,
            )

        args = self._parse_args("tail", setup, arg)
        if args is None:
            return False
        limit = args.count if args.count is not None else args.limit
        try:
            stream_event_table(
                self.store,
                self.ctx,
                filters=filter_from_args(args),
                after_seq=args.after_seq,
                limit=max(1, int(limit)),
                follow=False,
                interval=args.interval,
                width=args.width,
                ascii_mode=bool(args.ascii),
                use_color=False if args.no_color else None,
                json_output=bool(args.json_output),
                out=self.stdout,
            )
        except ValueError as exc:
            self._err(str(exc))
        return False

    def do_query(self, arg: str) -> bool:
        """Query URTLog events (`query [--status S] [--source SRC] [--table] [--limit N]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            _add_query_filter_args(p)
            p.add_argument("--limit", type=int, default=self.limit)
            p.add_argument("--table", action="store_true", help="Render result as a 2-line URTLog table")

        args = self._parse_args("query", setup, arg)
        if args is None:
            return False
        try:
            if args.table:
                stream_event_table(
                    self.store,
                    self.ctx,
                    filters=TableFilter(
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
                    ),
                    limit=args.limit,
                    follow=False,
                    width=self.width,
                    ascii_mode=self.ascii_mode,
                    use_color=False if self.no_color else None,
                    out=self.stdout,
                )
            else:
                rows = self.store.query(
                    self.ctx,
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
                self._print_json(rows)
        except ValueError as exc:
            self._err(str(exc))
        return False

    def do_show(self, arg: str) -> bool:
        """Inspect one event record under caller ACLs (`show <event_id>`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("event_id")

        args = self._parse_args("show", setup, arg)
        if args is None:
            return False
        rec = self.store.get_record(args.event_id)
        if rec is None:
            self._err(f"event not found: {args.event_id}")
            return False
        projected = self.store.policy.project_record(rec, self.ctx)
        if projected is None:
            self._err(f"access denied for event: {args.event_id}")
            return False
        self._print_json(projected)
        return False

    def do_append(self, arg: str) -> bool:
        """Parse and append one LOG/PLAN/TEMPLATE/TRIGGER/SENSOR DSL statement."""
        line = arg.strip()
        if not line:
            self._err("usage: append <LOG|PLAN|TEMPLATE|TRIGGER|SENSOR URT(...) URI(...) ...>")
            return False
        try:
            rec = parse_dsl_line(line, actor=self.ctx.principal, owner_principal=self.ctx.principal)
            inserted = self.store.append(rec)
            self._print_json({"inserted": inserted, "event_id": rec.event_id, "dsl": rec.to_dsl()})
        except ValueError as exc:
            self._err(str(exc))
        return False

    def do_tree(self, arg: str) -> bool:
        """Render chronological Logic Tree in Time (`tree [--repo R] [--op-prefix P] [--json]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("--call-prefix")
            p.add_argument("--op-prefix")
            p.add_argument("--res-prefix")
            p.add_argument("--time-prefix")
            p.add_argument("--repo")
            p.add_argument("--limit", type=int, default=200)
            p.add_argument("--json", dest="json_output", action="store_true")

        args = self._parse_args("tree", setup, arg)
        if args is None:
            return False
        tree = self.store.logic_tree(
            self.ctx,
            call_prefix=args.call_prefix,
            op_prefix=args.op_prefix,
            res_prefix=args.res_prefix,
            time_prefix=args.time_prefix,
            repository=args.repo,
            limit=args.limit,
        )
        if args.json_output:
            self._print_json(tree)
        else:
            ascii_tree = tree.get("ascii") or "(no matching events)"
            self.stdout.write(ascii_tree + "\n")
            self.stdout.flush()
        return False

    def do_custody(self, arg: str) -> bool:
        """Inspect full SOA/POA/URN chain of custody (`custody <urn>`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("urn")

        args = self._parse_args("custody", setup, arg)
        if args is None:
            return False
        self._print_json(self.store.custody_chain(args.urn, self.ctx))
        return False

    def do_lineage(self, arg: str) -> bool:
        """Trace backward/forward lineage for a URN (`lineage <urn>`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("urn")

        args = self._parse_args("lineage", setup, arg)
        if args is None:
            return False
        self._print_json(self.store.trace_lineage(args.urn, self.ctx))
        return False

    def do_brief(self, arg: str) -> bool:
        """Generate Heyasa compact temporal brief (`brief [--repo R] [--window-seconds N]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("--repo")
            p.add_argument("--window-seconds", type=int, default=7200)

        args = self._parse_args("brief", setup, arg)
        if args is None:
            return False
        now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        self._print_json(
            self.store.heyasa_brief(self.ctx, now_us=now_us, window_seconds=args.window_seconds, repository=args.repo)
        )
        return False

    def do_insights(self, arg: str) -> bool:
        """Summarize SOA/POA/URN access audit and DENY hotspots (`insights [--deny-threshold N]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("--deny-threshold", type=int, default=2)

        args = self._parse_args("insights", setup, arg)
        if args is None:
            return False
        self._print_json(self.store.access_insights(self.ctx, deny_threshold=args.deny_threshold))
        return False

    def do_plan_dag(self, arg: str) -> bool:
        """Resolve planned intents into topological DAG (`plan-dag [--repo R]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("--repo")

        args = self._parse_args("plan-dag", setup, arg)
        if args is None:
            return False
        self._print_json(self.store.plan_dag(self.ctx, repository=args.repo))
        return False

    def do_verify_chain(self, arg: str) -> bool:
        """Verify tamper-evident event hash chain (`verify-chain`)."""
        if arg.strip():
            self._err("verify-chain takes no arguments")
            return False
        self._print_json(self.store.verify_chain())
        return False

    def do_registry(self, arg: str) -> bool:
        """Search unified URI/URL/URN registry (`registry [--kind uri|url|urn] [--prefix P] [--query Q]`)."""
        def setup(p: argparse.ArgumentParser) -> None:
            p.add_argument("--kind", choices=("uri", "url", "urn"))
            p.add_argument("--prefix")
            p.add_argument("--system")
            p.add_argument("--query")
            p.add_argument("--limit", type=int, default=self.limit)

        args = self._parse_args("registry", setup, arg)
        if args is None:
            return False
        with UnifiedRegistry(self.store.state_dir, policy=self.store.policy) as reg:
            reg.sync_from_store_and_vault(
                self.store,
                UrnVault(self.store.state_dir / "vault", policy=self.store.policy),
            )
            items = reg.search(
                self.ctx,
                kind=args.kind,
                prefix=args.prefix,
                system=args.system,
                text=args.query,
                limit=args.limit,
            )
            self._print_json({"count": len(items), "items": items})
        return False

    def do_status(self, arg: str) -> bool:
        """Show active journal stats, display settings, and REST/MCP entrypoints (`status`)."""
        if arg.strip():
            self._err("status takes no arguments")
            return False
        row = self.store.conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(MAX(seq), 0) AS latest_seq FROM events"
        ).fetchone()
        payload = {
            "state_dir": str(self.store.state_dir),
            "db_path": str(self.store.db_path),
            "principal": self.ctx.principal,
            "clearance": self.ctx.max_sensitivity,
            "events_total": int(row["total"]) if row is not None else 0,
            "latest_seq": int(row["latest_seq"]) if row is not None else 0,
            "settings": {
                "width": self.width,
                "effective_width": resolve_terminal_width(self.width),
                "limit": self.limit,
                "interval": self.interval,
                "ascii": self.ascii_mode,
                "color": not self.no_color,
            },
            "surfaces": {
                "rest_api": "urtlog serve-rest (or urtlog-api, default 127.0.0.1:18799)",
                "mcp_stdio": "urtlog serve-mcp (or urtlog-mcp)",
                "live_table": "urtlog table",
            },
        }
        self._print_json(payload)
        return False

    def do_set(self, arg: str) -> bool:
        """Update display settings (`set <width|limit|interval|ascii|color> <value>`)."""
        try:
            tokens = self._split_tokens(arg)
        except ValueError as exc:
            self._err(str(exc))
            return False
        if len(tokens) != 2:
            self._err("usage: set <width|limit|interval|ascii|color> <value>")
            return False
        key, val = tokens[0].lower(), tokens[1]
        if key in {"principal", "role", "roles", "group", "groups", "clearance"}:
            self._err(f"cannot modify immutable AccessContext field '{key}' inside session")
            return False
        try:
            if key == "width":
                if val.lower() in {"auto", "none"}:
                    self.width = None
                else:
                    self.width = max(40, int(val))
            elif key == "limit":
                self.limit = max(1, int(val))
            elif key == "interval":
                self.interval = max(0.05, float(val))
            elif key == "ascii":
                self.ascii_mode = _parse_bool(val)
            elif key == "color":
                self.no_color = not _parse_bool(val)
            else:
                self._err(f"unknown setting '{key}' (allowed: width, limit, interval, ascii, color)")
                return False
        except ValueError as exc:
            self._err(str(exc))
            return False
        self._print_json({
            "width": self.width,
            "limit": self.limit,
            "interval": self.interval,
            "ascii": self.ascii_mode,
            "color": not self.no_color,
        })
        return False

    def do_quit(self, arg: str) -> bool:
        """Exit the URTLog shell."""
        return True

    def do_exit(self, arg: str) -> bool:
        """Exit the URTLog shell."""
        return True

    def do_EOF(self, arg: str) -> bool:  # noqa: N802
        """Exit cleanly on EOF (Ctrl+D)."""
        self.stdout.write("\n")
        self.stdout.flush()
        return True


def configure_shell_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Attach URTLog interactive shell arguments to an argparse parser."""
    parser.add_argument("-c", "--command", action="append", default=[],
                        help="Run one shell command non-interactively (repeatable) and exit")
    parser.add_argument("--width", type=int, default=None, help="Default table width in columns")
    parser.add_argument("--limit", type=int, default=20, help="Default event count limit")
    parser.add_argument("--interval", type=float, default=0.5, help="Default live table poll interval in seconds")
    parser.add_argument("--ascii", action="store_true", help="Default to ASCII borders")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    return parser


def add_shell_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the `shell` subcommand on an argparse subparsers object."""
    return add_configured_subparser(
        subparsers,
        "shell",
        "Start interactive URTLog CLI shell REPL (table, tail, query, tree, custody, registry, ...)",
        configure_shell_parser,
    )


def run_shell_command(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the `shell` command either in `-c` batch mode or interactive REPL loop."""
    shell = UrtShell(
        store,
        ctx,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        width=args.width,
        limit=args.limit,
        interval=args.interval,
        ascii_mode=bool(args.ascii),
        no_color=bool(args.no_color),
    )
    commands = getattr(args, "command", None) or []
    if commands:
        return shell.run_commands(commands)
    try:
        shell.cmdloop()
    except KeyboardInterrupt:
        (stdout or sys.stdout).write("\n")
        (stdout or sys.stdout).flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m urtlog.shell`)."""
    parser = argparse.ArgumentParser(prog="urtlog-shell", description="Interactive URTLog CLI shell")
    parser.add_argument("--state", type=Path, default=resolve_state_dir() or Path(".urtlog"),
                        help="Journal directory (defaults to URTLOG_STATE_DIR, then .urtlog)")
    parser.add_argument("--principal", default="heyasa")
    parser.add_argument("--role", action="append", default=[])
    parser.add_argument("--group", action="append", default=[])
    parser.add_argument("--clearance", default="internal", choices=("public", "internal", "restricted", "secret"))
    configure_shell_parser(parser)
    args = parser.parse_args(argv)
    ctx = AccessContext(
        principal=args.principal,
        roles=frozenset(r.strip() for r in (args.role or []) if r.strip()),
        groups=frozenset(g.strip() for g in (args.group or []) if g.strip()),
        max_sensitivity=args.clearance,
    )
    with UrtLogStore(args.state) as store:
        return run_shell_command(args, store, ctx)


if __name__ == "__main__":
    raise SystemExit(main())
