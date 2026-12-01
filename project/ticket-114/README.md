# Ticket 114: Extend uribus app domain discovery and invocation to HeyAsa surface schemes

- **ID**: ticket-114
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Extend `proc://uribus/app/discover` and `proc://uribus/app/invoke` prefix/B-tree filters in `src/urtlog/uribus_domain_routes.py` to recognize HeyAsa GUI/VUI/TUI runtime surface schemes (`heyasa://`, `willmux://`, `willgui://`, `twinpilot://`, `shellmux://`) with regression coverage in `tests/test_uribus_domain_routes.py`.
`SESSION_EXECUTION_AUTHORIZATION` recorded for autonomous implementation and protected Validator publication.

## Acceptance criteria

- [x] AC-01: `proc://uribus/app/discover` and `proc://uribus/app/invoke` resolve and authorize `heyasa://`, `willmux://`, `willgui://`, `twinpilot://`, and `shellmux://` schemes without leaking other domains.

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
