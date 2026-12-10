# Ticket 182: Make the advisory decision-slice access context explicit

- **ID**: ticket-182
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-10

## Goal and scope

`fetch_decision_slice` built its access context as a constant around a caller-supplied
`principal`:

```python
ctx = AccessContext(principal=principal, roles=frozenset({"assistant"}),
                    groups=frozenset({"ops"}), max_sensitivity="internal")
```

A principal is a label, not an identity, so naming yourself `heyasa` (or anything) also
granted the `ops` group and `internal` clearance. The profile asks for
`accessContextFailClosed` and an explicit role allowlist, and this seam had neither.

Scope: `src/urtlog/bridge_kernel.py` plus a new test module. The defaults keep the historical
advisory identity so no caller changes behaviour today; the point is that the caller can now
state — and narrow — its own grant, and that the seam is visible instead of implied.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: `roles`, `groups` and `max_sensitivity` are explicit keyword arguments with the
      historical values as defaults.
- [x] AC-03: The default context is pinned by a test, so a future change to it is a decision
      rather than a drift.
- [x] AC-04: `groups=()` proves that a principal name does not grant group membership.
- [x] AC-05: A lowered clearance and the registry query arguments reach the client unchanged.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_bridge_decision_slice_context.py -q` → `4 passed`.
- Deployed verification command (`-o addopts=`, `-p no:cacheprovider`,
  `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`) → **532 passed**, exit 0
  (`.subactor/recovery/ticket-182-ci-command.log`).
- `ruff check` on both files → clean.
- Red on base `9dcf023` (`.subactor/recovery/staged-slice-baseline`) → **3 failed, 1 passed**:
  the three tests that pass a narrow context fail with `TypeError` because the parameters did
  not exist. The remaining test is the compatibility control and passes on both revisions.

## Recorded, cross-repository

The same constant context is duplicated in another repository:
`heyasa/heyasa/heyasa/urtlog_bridge.py:295` builds
`AccessContext(principal=principal, roles={"assistant"}, groups={"ops"}, max_sensitivity="internal")`
before calling `kernel.build_decision_slice`. That copy keeps the original behaviour and needs
its own ticket in `heyasa/heyasa`; this change only removes the *uritlog-side* assumption and
documents the migration target.

Not claimed: any execution, lease, review or merge authority, and no claim that the advisory
caller's identity is now correct — only that it is no longer hardcoded here.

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
