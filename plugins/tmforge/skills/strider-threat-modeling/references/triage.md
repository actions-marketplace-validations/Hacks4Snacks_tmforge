# Review dispositions and updates

Use for actual review decisions, not for the agent's own evidence check. Never infer acceptance, a reviewer,
an approval or an implementation change from an automated check.

## Record the current decision

Keep only the current decision in the threat's `triage` array. Record `date`, `reviewer`, `decision`, `status`
and `rationale`, plus `reference`, `relatedThreatIds`, `workItemIds` and `evidenceIds` where applicable. Replace
superseded decisions; Git retains earlier versions. For `mitigated`, `accepted` or `transferred` threats, the
latest triage status must match the threat status, with an accountable threat owner and supporting evidence.

| Decision | Meaning and requirements |
| --- | --- |
| `confirmed` | Reviewed and stands as written. |
| `corrected` | The ledger was amended; the rationale explains the change. |
| `disputed` | Existence, scope or severity remains disputed. Record a durable `reference`. |
| `duplicate` | The reviewer asserts overlap. Supply `relatedThreatIds` while unresolved. |
| `deferred` | Valid and understood, deliberately not scheduled. |
| `resolved` | The reviewer states it is addressed. Requires `evidenceIds` and entry status `mitigated` or `transferred`. |

Review decides disposition, not whether a control runs. Record the commit, pull request or runtime observation
in the evidence ledger first, at its actual rank. A reviewer's recollection is an `assumption`, not `runtime`
evidence. A scope input's `resolved` status is not risk closure.

## Apply comments without rebuilding from scratch

In `update` mode edit the ledger and rerender, not the generated report. Preserve IDs and author-owned
decisions. Never reallocate the inventory to absorb a comment; doing so can detach suppressions, work items
and comments. One author reconciles changes; reviewers comment rather than edit. In `verify` mode report
discrepancies without changing any artifact.

| Class | Reconcile |
| --- | --- |
| Disposition | Current decision or evidenced removal; repair coverage. |
| Evidence correction | Evidence, control, disposition and residual risk. |
| Scope dispute | Re-scope, or retain a current transferred risk with its owner or enforceable contract. |
| Duplicate claim | Keep the claim while unresolved. On confirmation, reconcile coverage and references with the surviving finding. |
| Topology correction | Elements, flows, coverage, geometry and justifications. |

Remove resolved findings that no longer represent a current risk and scenarios that no longer apply only on
verified implementation or scope evidence, not on the status label alone. Preserve applicable controls, evidence,
accepted residual risks and transfers still relied upon. Record removal reasons and verification references in
the review diff, PR or commit, not archive arrays, tombstones or closure histories in the artifacts.

After removal reconcile inventory, guarantees, coverage, related threat references, suppressions, manifest
properties and counts. A category with no remaining finding needs an evidence-backed `not-applicable`
rationale or an `unresolved` question linked by `unknownId`, not a deleted cell.
Remove assumptions, scope inputs and evidence only when no longer used.

Regenerate affected diagrams after topology changes and reconcile properties or suppressions when references
change. Validate with `validate_analysis.py --baseline <previous-analysis.json>` as described in the
[package workflow](./packages.md). Check removal evidence against the original, not just the revised ledger.
Re-baseline before circulating a draft. Mark unmodeled material drift `stale`.

For pull-request review, collect comments before merge and retain durable thread references. Only when authorized
to respond, reply on the originating thread with the threat ID, decision and correcting commit.
