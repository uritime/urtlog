# Ticket 177: Fail closed on URL entries in the registry ACL

- **ID**: ticket-177
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

`UnifiedRegistry.search` documents itself as "ACL-filtered" but the filtering switch only
covered two kinds:

```python
if item["kind"] == "uri":    ... can_view_uri ...
elif item["kind"] == "urn":  ... can_view_urn ...
out.append(item)             # url entries reached here unchecked
```

Reproduction on `1222b47` (`.subactor/recovery/probe-registry-acl/probe.py`), searching
with `max_sensitivity="internal"` over three `secret` entries:

```
url  secret   https://secret.example/v1
total visible to max_sensitivity=internal: 1
```

The URI and URN entries were filtered correctly; the URL entry was published. A URL entry
discloses **where** a secret service lives, so this is an information leak on the advisory
path (`fetch_decision_slice`, POA export, D1 candidate retrieval all read this search).

Scope: `src/urtlog/registry.py` (URL branch plus a fail-closed `else`),
`src/urtlog/security_acl.py` (`can_view_url`, mirroring `can_view_urn`), and a new test
module. No new policy rule type and no change to settlement, bus dispatch or the write
path.

Recorded but out of scope: `bridge_kernel.fetch_decision_slice` builds its `AccessContext`
with hardcoded `groups={"ops"}` and `roles={"assistant"}`, so a group-gated entry is
returned to any caller whose principal lacks that group. That needs an explicit decision
about the advisory caller's identity, so it is not folded into this security fix.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: A `secret` URL entry is not returned to `internal` clearance.
- [x] AC-03: URI and URN filtering is unchanged (no regression on the existing kinds).
- [x] AC-04: An `internal` URL entry stays visible to `internal` clearance, so discovery is
      not broken by the fix.
- [x] AC-05: A URL entry above the clearance floor is hidden.
- [x] AC-06: The ACL switch ends fail-closed for a kind it did not evaluate. The schema
      `CHECK (kind IN ('uri','url','urn'))` makes such a row unreachable today; the test
      asserts that impossibility instead of pretending to exercise the branch.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_registry_acl_fail_closed.py -q` → `6 passed`.
- `python3 -m pytest -q` (full repository suite) → recorded in
  `.subactor/recovery/ticket-177-full-suite.log`.
- `ruff check` on the new test → clean; `security_acl.py` keeps its 3 pre-existing `F401`
  findings (identical count on base `1222b47`), so this change adds none.
- Red/green: on `1222b47` the new module fails on the secret-URL case and on
  `can_view_url` not existing; with the change it passes 6 of 6.

Not claimed: any execution, lease, review or merge authority, and no claim that the
advisory slice's caller identity is correct (see the recorded item above).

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
