# Ticket 191: Close persistent SQLite readers when a store closes

- **ID**: ticket-191
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

`UrtLogStore.close()` and `UnifiedRegistry.close()` closed only the writer
connection. The thread-local query-only readers from ticket-187 stayed open — one
per thread that read, pinned to a closed (often deleted) database. RC5.98/RC5.99
reported seven `ResourceWarning: unclosed database` against UrtLog `main` and none
against their bundled UrtLog; `close_persistent_readers()` was only ever called by
tests.

Readers are shared by every store object on a path (one store per thread is
common, e.g. `tests/test_facts.py::test_concurrent_imports_ask_once`). A first fix
that closed readers by path on every `close()` segfaulted SQLite there: one
thread's close shut readers another thread's live store was using. Hence:

- `src/urtlog/sqlite_lifecycle.py` — every persistent reader is registered by path
  with its owning pid and thread cache; `acquire_owner`/`release_owner` count open
  stores per path and the **last** release evicts and closes the path's readers in
  all threads; `close_readers_for` is the explicit, unconditional variant. Readers
  inherited across fork are forgotten, never closed (RC5.54 rule).
- `src/urtlog/store.py`, `src/urtlog/registry.py` — acquire in `__init__`, release
  once in `close()` (idempotent).
- `tests/test_store_closes_persistent_readers.py` — 8 tests.

Contract (unchanged in spirit, now explicit): no thread may read a path while its
last store closes; opening a new store on that path concurrently with that last
close is a host ordering error.

## Acceptance criteria

- [x] AC-01: Closing the last store on a path closes its readers in every thread (`test_close_closes_readers_in_every_thread`).
- [x] AC-02: Stores sharing a path keep their readers until the last one closes; double `close()` is harmless (`test_readers_shared_by_stores_on_one_path_survive_until_the_last_close`).
- [x] AC-03: Concurrent per-thread stores on one path never close each other's readers (`test_threads_with_their_own_store_on_one_path_do_not_close_each_other`; the earlier path-only fix segfaulted `test_facts`).
- [x] AC-04: A store reopened on the same path gets a fresh reader; other paths are untouched.
- [x] AC-05: 20 open/close cycles produce no `unclosed database` ResourceWarning; `UnifiedRegistry.close()` behaves the same.
- [x] AC-06: A forked child never closes the parent's readers.

## Evidence

| Check | Result |
|---|---|
| New tests against unfixed `main` (copy outside the repo, `-c /dev/null`) | 6 failed, 2 passed |
| New tests with the fix | 8 passed |
| `PYTHONPATH=src pytest -q tests` (3 runs) | 578 passed each |
| RC5.98 / RC5.99 package suites on this source, `-W always::ResourceWarning` | 43 OK / 46 OK, 0 warnings (7 each on `main`) |
| UriPot `main` full suite with this UrtLog on `PYTHONPATH` | 580 passed |

Session authority: the user asked to continue after being offered to fix this
leak through a UrtLog ticket ("kontynuuj", 2026-12-10).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->

## Follow-up: CI-order leak attribution (2026-12-10)

The deployed verification runs the whole suite in one process. In that order
`test_open_close_cycles_leave_no_unclosed_database` failed with two
`unclosed database` ResourceWarnings while the same test passed in isolation
(8 passed) and together with the fork-safety tests (11 passed).

Cause: garbage left by *earlier* tests (stores opened in their own threads,
factored children) was still reachable when the test took its warning capture,
and the in-window `gc.collect()` collected it, attributing those warnings to the
twenty cycles under test.

Fix: drain the process garbage with `gc.collect()` **before** opening the
`catch_warnings` window. The assertion still requires zero `unclosed database`
warnings for the twenty open/close cycles; it no longer speaks for other tests.

Evidence, same command the CI profile uses (`-o addopts=`):

| Scope | Result |
| --- | --- |
| file alone | 8 passed |
| file + `test_sqlite_reader_fork_safety.py` | 11 passed |
| full suite before fix | 1 failed, 577 passed |
| full suite after fix | **578 passed in 49.01s** |
