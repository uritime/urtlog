# Ticket 180: Run UriBus client async tests without pytest-asyncio

- **ID**: ticket-180
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

`onedev/local-verify` has been red for every PR in this repository. The failing command was
recovered from the deployed coordinator configuration
(`/app/config/repositories.toml`, entry `uritime/urtlog`, `pull_request_verification`) and
reproduced locally. Its third command is:

```python
[python, '-I', '-B', '-c',
 "import sys; sys.path.insert(0, 'src'); import pytest; raise SystemExit(pytest.main(sys.argv[1:]))",
 '--rootdir', '.', '-c', 'pyproject.toml', '-o', 'addopts=', '-q', '-p', 'no:cacheprovider', 'tests']
```

with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` in the environment. Under that policy two tests in
`tests/test_uribus_client.py` failed:

```
async def functions are not natively supported.
FAILED tests/test_uribus_client.py::test_operation_sync_and_async_plus_sensor_debounce
FAILED tests/test_uribus_client.py::test_asgi_middleware_skips_health_and_normalizes_mutating_paths
2 failed, 524 passed
```

They were marked `@pytest.mark.asyncio`, but `pytest-asyncio` is not a project dependency
and plugin autoload is disabled by the verification command. Passing PRs only looked green
locally because this host has the plugin installed and autoloaded.

Correction to an earlier claim: the failure had been attributed to the verification image's
interpreter. That remains plausible for other repositories, but for **this** repository the
cause is in the repository's own tests and is reproducible without any image or credential.

Scope: `tests/test_uribus_client.py` only. Both tests keep their assertions and their
`async` code paths; they now drive the coroutines through `asyncio.run`, so the suite
behaves the same with or without the plugin.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: The exact deployed verification command passes.
- [x] AC-03: No `@pytest.mark.asyncio` marker or plugin dependency remains in the suite.
- [x] AC-04: Both tests still assert the same JSONL shapes, causation links and ASGI
      behaviour.
- [x] AC-05: No runtime source changed.

## Validation evidence

- Before: `526 collected`, `2 failed, 524 passed` with the deployed command (log:
  `.subactor/recovery/ci-command-repro.log`).
- After: **526 passed**, exit 0, with the same command and the same environment
  (`.subactor/recovery/ticket-180-ci-command.log`).
- `python3 -m pytest -q` in this worktree also passes, so the change does not depend on the
  plugin being absent.

Not claimed: that `onedev/local-verify` is green until the deployed runner re-runs, and no
execution, lease, review or merge authority.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
