# Ticket 070: Verify exact URTLog source releases before deployment

- **ID**: ticket-070
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Prepare a repeatable source release from an exact commit on `origin/main`. Verify the complete payload and its Git provenance before handing it to the deployment controller. The request to improve URTLog deployment authorizes this bounded session.

## Acceptance criteria

- [x] AC-01. Staging creates a complete artifact and SHA-256 receipt from committed source bytes.
- [x] AC-02. Repeat staging verifies the existing release in place. Changed, missing, unexpected or non-regular files are rejected.
- [x] AC-03. An isolated URTLog API starts from the staged published source and writes and reads an event.

## Prepare and verify a release

Run from the admitted repository checkout with the approved Wellman launcher.

```sh
"$WELLMAN_BIN" run --root . -- python -m urtlog.release \
  --repository . --revision "$SOURCE_SHA" --destination "$STAGING_DIR"
```

Repeat the command with the same destination to verify the artifact against Git before activation. The deployment controller can use `release.json` to bind the revision and file digests to its plan.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | M |
| Estimated effort | 59 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
