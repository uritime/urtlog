# Ticket 012: Support explicit proposal-only mutating candidates for D1 under the verified-catalog model (PLF-29710)

- **ID**: ticket-012
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for implementing and publishing `PLF-29710`
("Define how mutating process choices are offered to D1 under the verified-catalog model").

Introduce an explicit, opt-in `mutating_proposal` candidate class across
`adapters.py`, `registry.py`, `decision.py`, `server.py`, and `cli.py` so D1
can propose verified mutating procedures (such as `proc://willman/projects/start/v1`)
bound to a declared `admission_owner`, while unconditionally keeping default
reads fail-closed (`include_mutating_proposals=False`), rejecting invalid
descriptor bindings, refusing execution resolution in `PolyglotUriCatalog` /
`UrtExecutor`, and always keeping `advisory_only=True` and `execution_allowed=False`.

## Acceptance criteria

- [x] AC-01: Default `decision_candidates` and `export_poa_registry` keep
  mutating declarations excluded unless `include_mutating_proposals=True` and
  `allowed_effects` explicitly permit their effects.
- [x] AC-02: Mutating proposal bindings require `proposal_only=True`, a
  nonempty `admission_owner`, and explicit `advisory_permissions`, and are
  unconditionally refused by `PolyglotUriCatalog.resolve` and `UrtExecutor`.
- [x] AC-03: `UrtDecisionAdvisor`, `UrtServiceFacade`, and `cli.py` label
  selected mutating proposals with `selected_candidate_class`,
  `selected_admission_owner`, and `requires_owner_admission`, audit them in
  `UrtLogStore`, and pass full `pytest`, `./project/governance-check.sh`, and
  `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
