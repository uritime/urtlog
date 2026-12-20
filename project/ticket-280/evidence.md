# Ticket 280 evidence

- Base SHA: `30b2be2e6e25fa79074502db76a2cc9541f25463`
- Worktree: `.worktrees/ticket-280--urtlog-compatibility-ci-exact-head-and-base-fix`
- Changed implementation files:
  - `.github/workflows/urtlog-compatibility.yml`
- Full suite: `PYTHONPATH=src .venv/bin/python -m pytest -q` -> 815 passed, 1 skipped.
- Governance: `./project/governance-check.sh --base origin/main` -> `GOV-PASS: passed (0 errors, 0 warnings)`.
- CI fix: exact PR head checkout (`github.event.pull_request.head.sha || github.sha`), `fetch-depth: 0`, `WELLMANIFEST_BASE_SHA` for PR base/push before-SHA, and `PYTHONPATH=src` so repo-root artifacts resolve in pytest.
- Branch intentionally does not modify `project/TICKETS.md`.
