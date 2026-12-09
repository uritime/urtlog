# Ticket 178: Forbid wildcard roles in handler and service allowlists

- **ID**: ticket-178
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

The profile requires `forbidWildcardRoles` and `requireExplicitRoleAllowlist`, but two
allowlist checks treated `"*"` as "every role passes":

```python
# src/urtlog/uribus.py  (_authorize_local)
if allowed is not None and "*" not in allowed and "system" not in role_set and not (allowed & role_set):

# src/urtlog/service_permissions.py  (CapabilityGrant.permits_caller)
if (owner_principal and ctx.principal == owner_principal) or "*" in self.allowed_roles:
```

No call site in the repository passes `"*"` today (38 `register_handler` calls, all
explicit role tuples), so the hole was latent rather than exploited — but a single
`allowed_roles=("*",)` would have authorized every caller, and nothing would have said so.

Scope:

- `src/urtlog/uribus.py`: `register_handler` refuses a wildcard role with
  `UriBusError("WILDCARD_ROLE_FORBIDDEN")` before anything is stored, so the refused
  registration leaves no handler behind.
- `src/urtlog/service_permissions.py`: the check moves into the existing
  `CapabilityGrant.__post_init__` validation (so the grant cannot be built at all) and the
  now-unreachable `"*"` shortcut is removed from `permits_caller`.
- `tests/test_role_allowlist_no_wildcard.py`.

Recorded, not fixed in this scope:

- `allowed_roles=None` still means "no role restriction". Two handlers
  (`cli.py:531`, `server.py:175`, both `proc://uribus/system/ping`) rely on it, so
  requiring an explicit allowlist changes behaviour for callers that ping with no roles.
- `UriBusTrustStore.assert_roles` also accepts a wildcard for a **trusted node**, but it
  already refuses to let such a node claim `system`; that is a mesh-trust decision, not a
  handler allowlist, and is left as is.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: A handler registered with `"*"` in `allowed_roles` is refused and not stored.
- [x] AC-03: A `CapabilityGrant` with `"*"` in `allowed_roles` fails at construction.
- [x] AC-04: Explicit role allowlists keep authorizing matching callers and refusing others.
- [x] AC-05: `permits_caller` still honours the owner principal and still refuses a
      non-matching role without a wildcard shortcut.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_role_allowlist_no_wildcard.py -q` → `4 passed`.
- `python3 -m pytest -q` (full repository suite) → recorded in
  `.subactor/recovery/ticket-178-full-suite.log`.
- Red on base `655b931` (`.subactor/recovery/staged-wildcard-baseline`) → **2 failed,
  2 passed**: the wildcard registration and the wildcard grant were accepted. The two
  explicit-role tests pass on both revisions, so they are regression controls, not proof
  of the fix.

Not claimed: any execution, lease, review or merge authority, and no claim that every
allowlist in the runtime is now explicit (see the recorded `None` default above).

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
