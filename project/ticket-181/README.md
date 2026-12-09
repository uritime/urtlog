# Ticket 181: Guard the suite against plugin-dependent test markers

- **ID**: ticket-181
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

Ticket-180 fixed the immediate cause of a permanently red `onedev/local-verify`: two tests
relied on a third-party marker while the deployed runner disables plugin autoload
(`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `-o addopts=`, `-p no:cacheprovider`). That class of
regression is invisible on any developer host that has the plugin installed, so it survived
for days.

Scope: a new `tests/test_ci_plugin_policy.py` that fails when the suite starts depending on a
marker the deployment does not provide. No runtime change, no CI change.

Two static checks over `tests/*.py`:

1. every `pytest.mark.<name>` must be a pytest builtin (`parametrize`, `skip`, `skipif`,
   `xfail`, `usefixtures`, `filterwarnings`) — anything else implies a plugin;
2. no `async def test_…` unless an asyncio plugin is declared, because the runner will not
   load one.

The detector is demonstrated to fire on the exact historical file: at `13bdf07`
`tests/test_uribus_client.py` yields markers `['parametrize', 'asyncio', 'asyncio']` and two
async test functions; at the current head it yields `['parametrize']` and zero.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: A non-builtin marker in `tests/` fails the suite with the offending files named.
- [x] AC-03: An async test function in `tests/` fails the suite with a remediation hint.
- [x] AC-04: The detector is shown to fire on the pre-fix revision and to be clean now.
- [x] AC-05: The deployed verification command still passes.

## Validation evidence

- `python3 -m pytest tests/test_ci_plugin_policy.py -q` → `2 passed`.
- Deployed command (`python -I -B -c … --rootdir . -c pyproject.toml -o addopts= -q
  -p no:cacheprovider tests`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`) → **528 passed**, exit 0
  (`.subactor/recovery/ticket-181-ci-command.log`).
- Detector teeth: pre-fix revision flags two asyncio markers and two async tests; current
  head flags none.

Not claimed: that a plugin-free suite proves runtime behaviour, and no execution, lease,
review or merge authority.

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
