# Ticket 020: Add PyPI release publish workflow for uritime-urtlog

- **ID**: ticket-020
- **Owner**: agent:antigravity (SESSION_EXECUTION_AUTHORIZATION from user request)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Add a GitHub Actions release workflow (`.github/workflows/publish-pypi.yml`)
that builds, tests (`pytest`), validates (`twine check`), and publishes
`uritime-urtlog` to PyPI via OIDC Trusted Publishing on `v*` tags or explicit
`workflow_dispatch` with `publish=true`.

## Acceptance criteria

- [x] AC-01: `.github/workflows/publish-pypi.yml` is valid YAML with minimal workflow permissions (`contents: read`) and OIDC `id-token: write` scoped strictly to `publish-pypi`.
- [x] AC-02: Local package build (`python -m build` / YAML parse) and `./project/governance-check.sh` pass cleanly.
