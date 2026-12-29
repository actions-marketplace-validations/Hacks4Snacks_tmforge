---
name: strider-threat-modeling
description: 'Create deterministic, evidence-backed STRIDE threat models. Use for scope discovery, data-flow diagrams, trust boundaries, assets, security controls, threat enumeration, risk scoring, model verification, and structured threat-model reports.'
user-invocable: false
---

# Evidence-Backed Threat Modeling

Use this workflow for every threat-modeling task. It defines the canonical reasoning contract; render documents and
diagrams from that contract rather than reasoning independently in each artifact.

Resolve resources relative to this installed skill directory, never the analyzed repository's skills directory.
The scripts require Python 3.10+ and only its standard library. For every model creation or update and all
`.tm7` work, load the `threat-modeling-tmforge` skill by name for its managed launcher or user-selected CLI. Select the skill
provided by the `tmforge` plugin through the client's skill discovery, not a relative path outside this skill.

## When to load references

Read only the procedures needed for the task, **before** the work they cover. Examples are not evidence.

| Trigger | Required guide |
| --- | --- |
| Creating, updating or verifying a retained package, before the first edit | [Package workflow, layout and verification](./references/packages.md) |
| Recording the first evidence, reconciling architecture, tracing handoffs, writing or checking a ledger, or rendering a standalone report | [Authoring and examples](./references/authoring.md) |
| Recording or checking review decisions, resolving comments or removing findings | [Review dispositions](./references/triage.md) |

If a required guide is unavailable, report the affected step as incomplete. Do not substitute a similarly
named file from the system under review.

## 1. Freeze Scope and Mode

Select exactly one mode before discovery. This is a runtime choice, not a field in `analysis.json`:

- `formal-package` is the default for a new threat model, even when the prompt names no output format.
  Retain `analysis.json`, one `threat-model.md`, a
  [lifecycle sidecar](./references/packages.md#lifecycle-sidecar), and a
  tmforge-generated `.tm7`. Prefer a declarative manifest as the authoritative source.
- `analyze` is opt-in for a standalone report only. Use it only if the user explicitly requests that mode,
  asks for a report alone or excludes native output. The verb "analyze" alone does not select this mode.
  Validate a temporary ledger, render one Markdown report and remove the temporary ledger.
- `verify`: inspect existing artifacts and issue a lifecycle verdict without rewriting them unless requested.
- `update`: update the canonical ledger and affected artifacts while preserving stable IDs and the local convention.

For a generation benchmark or comparison, use `formal-package` for each trial and follow the
[native review procedure](./references/packages.md#comparison-trials). If the requested mode or unavailable
tooling prevents native review, report the trial as incomplete, not as a successful comparison.

Before any retained-package edits, preserve the previous ledger and run `validate_changed_packages.py snapshot`
with `--root` set to the analyzed repository. Use the same root for `verify` after all edits.

### Resolve scope inputs

Record every scope source in `scope.inputs`. Use this precedence to decide what to model:

1. Explicit user scope, exclusions, and selected output mode.
2. User-referenced work items, issues, pull requests, branches, commits, files, selections, documents, or model
   artifacts.
3. The nearest existing model that owns the referenced workflow or trust boundary.
4. A bounded primary workflow inferred from current implementation and documentation.

Scope precedence selects the subject of the review. Evidence precedence in section 2 determines whether claims about
that subject are true. Implementation evidence may contradict a requested change record, but it must not silently
replace the workflow the user asked to model.

When a Feature, User Story, Bug, issue, pull request, branch, or commit is referenced:

- Resolve the primary record and material links needed to understand requirements, acceptance criteria, design notes,
  rollout constraints, and security expectations.
- Inspect related changes, commits, and changed files for implemented behavior, controls, and gaps.
- Record primary and supporting references separately. Treat record text as intent, not implementation proof.
- Follow a link only when it can change assets, actors, entry points, boundaries, flows, controls, threats, risk,
  mitigation, or ownership. Do not expand to every linked record.
- If the reference cannot be read, retain it as an unavailable scope input and state what access or artifact is needed.

Record the workflow boundary, entry points, excluded adjacent systems, output location, artifact
convention, baseline revision when available, and lifecycle target before enumerating threats.

Read the sources' own account of the workflow first: README, design and architecture documents, diagrams, and API
or resource definitions. Use it to learn which systems send and receive the workflow's requests, who uses the
result and what each part is called. It is a map to verify against the implementation, not evidence that anything
runs.

Start from assets, entry points, privileged operations, data flows, and trust-boundary crossings. Keep diagram scope
separate from implementation-evidence scope: an external component belongs in evidence scope when it authenticates,
authorizes, validates, transforms, routes, stores, or performs a privileged action for a material flow.

Maintain a scope ledger with: component, security role, question to answer, evidence source, and disposition
(`implementation-review`, `contract-only`, or `unavailable`). Follow another dependency only when the current
component delegates the relevant control. Stop when the question is answered, the contract is sufficient, or
another hop cannot change the assessment. If evidence is unavailable, use the request procedure below.

For external implementation evidence, derive the owning source from imports, dependency manifests, deployment
artifacts, generated clients, source-control links, and repository metadata. Check established local workspaces first.
Use only authorized sources and tools. A link does not authorize a fetch, clone or wider search. Authentication,
authorization, network or metadata failures make a source `unavailable`, not evidence for or against a control.

### Request material missing evidence

First exhaust relevant, accessible sources. Before settling the architecture, ask once about outstanding
references that could change an actor, handoff, boundary, guarantee, enforcement decision, risk or owner.
Group related gaps. State **what** is missing, **where** it was referenced (source and locator), **why** it
matters and the smallest useful input: an authorized path, document, excerpt or clarification of revision.
Offer to continue without it. Never request credentials or contact an owner yourself.

If interactive, use the host's question tool or relay the request through the calling agent. On a decline,
no reply in unattended work, or a request not to interrupt, do not retry or broaden access. Record the
unavailable supporting `scope.inputs` entry, its rationale and `unknownId`; state the specific evidence
needed in the linked unknown. Keep going with supported claims. A request for uninterrupted work does not
waive required consent, including a native tool download.
On receipt, inspect the source, cite it at its actual evidence rank, update its status and revisit only the
affected architecture, coverage, guarantees and scores. In `verify` report the outcome without edits.

### Resolve model ownership and drift

Models are owned by a bounded workflow or trust boundary, not an individual change record. Record exactly one
`scope.ownershipDecision`:

- `analysis-only` for a nonpersistent analysis and `verify-only` for a verification-only assessment.
  When inspecting a retained ledger, leave its original ownership decision unchanged.
- `update` when actors, entry points, boundaries, lifecycle, and ownership remain within an existing model.
- `append` for a tightly coupled subflow that shares that context but needs a separate diagram or view.
- `create` for materially distinct actors, entry points, boundaries, lifecycle, or ownership.
- `replace` only when scope drift or stale structure makes an in-place update misleading.

Before `verify` or `update`, compare scope, metadata, boundaries, elements, flows, controls, and persisted findings with current evidence and the baseline. Review changes affecting actors, entry points, privileges, credentials, protocols, validation, logging, storage, and recovery. Mark unmodeled material drift `stale`; record the action, existing model reference, and rationale.

- **Removal:** on update, remove obsolete, out-of-scope, or no-longer-observed resources after scoped discovery; unavailable evidence or absence from one source is not enough. Keep resource-level detail for what remains in scope.
- **Consolidation:** combine resources only when evidence establishes equivalent identities, permissions, data, trust relationships, and lifecycle, without hiding material flows or controls. Similar names, types, or finding descriptions, including across pages or deployments, do not establish equivalence; diagram cleanup does not justify aggregation.
- **Agent reconciliation:** account for removed or combined resources against the original using existing scope rationale, evidence, and unknowns. Resolve this yourself; retain uncertain distinctions without requesting approval or adding artifacts, schema fields, or gates. Counts are a signal, not a target.

## 2. Build the Evidence Ledger

Unless in `verify`, [work incrementally](./references/authoring.md#work-incrementally) in a private working copy.
Save source claims and locators as you discover them, then the reconciled architecture and paths before STRIDE.
On resumption check the revision and use `validate_analysis.py --progress` to find unfinished work.

Assign evidence IDs `E001`, `E002`, and so on. Preserve existing IDs and append monotonically. Sort new evidence by
normalized reference and locator before allocation.

Use this precedence when sources disagree:

1. Current runtime or deployed configuration from the scoped environment.
2. Generated configuration and current implementation at the recorded revision.
3. Executable tests, schemas, and interface contracts.
4. Current operational procedures and maintained technical documentation.
5. Design documents, work items, change descriptions, and names.
6. Assumptions and inference.

Higher-ranked evidence determines the modeled current state. Record lower-ranked contradictory evidence as drift.
Never use intent as proof that a control is active. Every material boundary, element, flow, asset, control, and threat
must reference at least one evidence ID. For unavailable evidence, create an `unknown` entry stating what is needed.

### Reconcile controls and findings

- Compare documentation, change records, generated configuration, deployed configuration, tests, and implementation
  when they describe the same capability. Record material contradictions as drift.
- Prove the control runs on the scoped path. Trace the entrypoint, active configuration, effective identity and
  enforcement point. A name, dependency or shipped policy is not proof of use. Distinguish prevention from detection.
- Separate an implemented control from its residual gap. Mark current controls `implemented`, `partial`, or `unknown`;
  a partial or unknown control must state the gap and cannot reduce risk beyond what evidence proves. An
  `implemented` control needs evidence that it operates, not documentation, a change record or an assumption alone.
- For privileged or high-impact permissions, identify the workload and effective identity, trace all applicable
  bindings, roles, policies, and exceptions, and determine whether privileges can be split by workload, identity,
  mode, or operation. Do not infer effective permission from one local policy fragment.
- Classify each finding as `design-gap`, `implementation-defect`, `operational-gap`, or `unknown`. A suspected
  implementation defect remains `unknown` until implementation or runtime evidence confirms it.
- For external dependencies, analyze outage and recovery behavior. A transient failure must not cause destructive
  state changes, credential revocation, integrity loss, or data loss unless an evidenced requirement deliberately
  selects fail-closed behavior.

## 3. Build the Canonical Analysis Ledger

Use `validate_analysis.py --assemble` to produce [schema-compliant](./assets/analysis.schema.json) `analysis.json`
before writing prose or diagrams. Use a temporary ledger in `analyze`; retain it in `formal-package` and
`update`. In `verify`, inspect the original without assembly.

The ledger contains:

- scope inputs, lifecycle, baseline, exclusions, and the ownership decision;
- evidence, `inventory`, boundaries, elements, flows, `workflowPaths`, assets, `guarantees` and threat actors;
- STRIDE decisions, with each unresolved cell linked to the evidence question that decides it;
- classified threats with independent origin and lifecycle status, implementation status for current controls,
  mitigations, verification steps, assumptions, and unknowns;
- the review disposition trail recorded against each reviewed threat; and
- canonical risk counts generated from the threat array.

Declare `labelStyle`, `inventory`, `guarantees` and `workflowPaths` explicitly. Never fill missing
evidence with invented claims or hand-maintain duplicate counts in the report.

### Reconcile architecture before assessing threats

Read each in-scope architecture diagram as well as its accompanying text. Start a source inventory before
allocating model IDs. Account for each material box, identity, tier and handoff, including those found only in
code. Map it to ledger targets, explain its exclusion or record the unresolved fact. Compare in both directions:
what did the implementation add or contradict, and what did the diagram show that code here cannot confirm?
Do not copy visual grouping as a trust boundary. Reuse the [ledger conventions](./references/authoring.md#reconcile-sources-and-guarantees).

Establish placement and boundary membership, then identify the security properties the system promises to
preserve for each asset or participant. Cite each guarantee separately from evidence of enforcement. An
inferred promise needs confirmation, not control credit. Trace normal paths before evaluating the guarantees.

### Trace handoffs from trigger to outcome

- Resolve the trigger, producer and effective identity from the wiring. Never invent an operator, call or
  intermediary to complete a trace.
- Begin each path at the first sender a cited source names and end it where a cited source says the result is used,
  even outside the analyzed code. Draw such a system as an `external`. Draw a person as an `actor` only when a
  source describes what that person does; an API implies a caller, not a person. Say in `reviewContext` that the
  element is documented and not verified, and record an unknown for its identity and authorization.
- Draw a directed flow for each handoff that changes participants, data exposed or stored, authority, protection
  or the risk under review, even within a boundary. Assess the return independently.
- Distinguish handoffs **before** assessing STRIDE. Keep different assets, privileges, protection,
  enforcement points or lifecycle effects separate, even for the same endpoints and identical assessments.
  Only reuse a flow for evidenced equivalent transfers. Record their individual `operations` on the path
  in source order, including a read before a change that depends on it. A parallel-flow warning prompts
  review, not a merge. Never change materiality, invent a finding or drop a flow to clear a warning.
- An element is a deployed unit, identity, store or outside party. Describe a function, loop or library inside
  one process as part of that process unless it has its own identity, entry point or stored data. Keep a store
  that holds an asset as its own `data-store` even when a service such as an API server or database engine
  fronts it: connect it to the components that read or write it and name that service in `reviewContext`.
  Draw the service too where it decides or calls something itself; a store never starts a call.
- Draw arrows in payload direction. For a receiver-initiated read, name the initiator in `reviewContext` with
  evidence. If it is unclear, say so. A separate request needs its own material security effect.
- Declare `workflowPaths` in evidenced order, primary outcome first. Reuse IDs, including within a
  path; each target is the next source. Record missing handoffs as unknowns or exclusions, not guessed
  connections. Use `[]` when no path is evidenced. Keep flow endpoints on the same page.

### Declare trust tiers and boundary axes

Draw first the trust tiers a cited source establishes: the parts that different parties operate and can change,
such as a cloud control plane, a site cluster or a device management network. Inside a tier, draw a boundary
around components that act under their own identity when a control in the implementation or its deployment
manifests, such as a service account with a role binding, sets their authority apart from their neighbours.
Say in `reviewContext` when only the manifest, not a deployed instance, was seen. Do not draw a boundary
around every component: that makes every flow a crossing and hides the tiers.

Every boundary must have members and declare the trust change as `axis`: `authority`, `host`,
`network-segment`, `network-namespace`, or `process-isolation`.

Set `parentId` only where the inner boundary is a strict subset of the parent *on the same axis* and containment
is enforced by a verified control. List that boundary first in each member's `boundaryIds`, followed by every
enclosing boundary. For independent axes list each boundary in `boundaryIds` without `parentId`. The diagram
draws a boundary inside another whenever all of its members also belong to the other, so a component's own
boundary appears inside its tier whatever the order. Two boundaries that share only some members cannot both
be drawn around them: a shared member is drawn in the one it lists first, and the tables keep the other.

### Evidence where each component runs

Every material `process` and `data-store` evidences where it runs in `placementEvidenceIds`, drawn from its own
`evidenceIds`. Never infer deployment location from a repository or component name.

### Evidence the producer of every store

Every material `data-store` either receives at least one material inbound flow, or records in `producerRationale`
why no in-scope component writes it, naming the excluded renderer, external service, or bootstrap step that does.

An unidentified writer is a gap, not proof of an excluded writer. Name the missing evidence instead of
adding a placeholder source. Check the evidence for each store independently.

### Derive boundary crossings, do not assert them

A flow crosses every boundary containing exactly one of its endpoints. Sharing one axis does not cancel a
crossing on another. Assembly derives `crossesTrustBoundary`. Each exception requires a `crossingExemptions`
entry naming the specific boundary, rationale and supporting evidence.

## 4. Allocate Stable IDs and Ordering

Preserve every surviving ID; never renumber, reuse, or compact after deletion. Key generators, sidecars and
lookups on stable aliases or names, not inventory position. Prove rebuild stability against the previous
ledger with `validate_analysis.py --baseline`.

Follow the [allocation and labeling rules](./references/authoring.md#allocate-ids) for new entries. IDs are
global even when visible labels are local to a page. Append above the highest historical suffix per prefix.
Assembly sorts coverage by natural target ID and STRIDE order `S`, `T`, `R`, `I`, `D`, `E`.

IDs are references, not labels. A new ledger sets the top-level `labelStyle` to `name`, so diagrams show names
and tables show the ID after the name; each boundary, element and flow name is then unique on its page. On
update, keep the ledger's existing label style unless asked to change it.

Record threat provenance independently from lifecycle status:

- `manual`: authored from evidence-backed STRIDE analysis;
- `generated`: produced by an analyzer and reconciled into the canonical ledger; or
- `imported`: retained from a pre-existing register or external source.

Origin is immutable provenance unless evidence proves the entry was misclassified. It does not determine lifecycle:
a threat from any origin may be `open`, `mitigated`, `accepted`, `transferred`, or `unknown`.

## 5. Complete STRIDE Coverage

Required coverage targets are every material element and every material flow that crosses a trust boundary. Evaluate
all six STRIDE categories for each target in fixed order.

**Assess every target; write shared reasoning once.** Before drafting prose for a category, group targets
where the same rationale and evidence support the same disposition, or the same unknown decides it.
Split out exceptions before writing. Do not repeat a rationale just to name a different target.
Group the reasoning, not the components, flows, findings or risk scores.

In `work.json`, [record applicable groups with their findings](./references/authoring.md#record-applicable-coverage-once).
Prefer one inline entry for the whole finding when justified, or disjoint `targetIds` subsets otherwise.
Keep other decisions in top-level `coverage`. Declare each target/category pair exactly once.
After each batch, use `--progress` to find missing findings, conflicts, incomplete support and guarantee links.
A recorded disposition alone does not mean the assessment is complete.

Each coverage cell must be exactly one of:

- `applicable`: references one or more threat IDs for the same target and category;
- `not-applicable`: has no threat IDs and gives specific evidence **why the category does not apply**; or
- `unresolved`: a missing fact decides whether the category applies. The cell holds only `threatIds: []` and
  the `unknownId` of that evidence question. These are not findings or exclusions; `verified` is blocked
  until they are reassessed.

State each evidence question once, as an unknown, and point every cell it decides at it. The unknown names
the missing fact, the `evidenceNeeded`, `evidenceIds` for what raised it and, in `decides`, what each answer
settles for every STRIDE category it leaves open. Ask about one fact; split a question whose answers come
from different sources. Decide the cell instead when available evidence settles it or no answer would change
it. A concrete finding with an uncertain precondition is `applicable` with threat status `unknown`.

Absence of evidence and deferral to another cell do not establish non-applicability. Follow every deferral to
its supporting decision. Relate findings to affected guarantees; explain any guarantee with no finding.

Do not create generic checklist findings merely to fill a cell. A threat must identify the abuse path, preconditions,
affected target and asset, current controls, impact, and concrete mitigation. A shared threat may satisfy multiple
coverage cells only when every referenced target is explicitly included in that threat.

Every mitigation identifies the control to add or change, an accountable owner (`unassigned` when unresolved), the
implementation location or enforcement point, and an executable verification step.

## 6. Score Current Residual Risk

Score the current residual risk after controls proven by evidence. An unknown control does not lower likelihood or
impact; mark confidence lower without asserting that the control is absent.

Choose the highest applicable likelihood anchor:

| Score | Observable anchor                                                                                                                          |
|-------|--------------------------------------------------------------------------------------------------------------------------------------------|
| 1     | Requires trusted administrative control plus exceptional timing, with verified preventative controls.                                      |
| 2     | Requires specialized access or uncommon timing and bypass of strong, verified controls.                                                    |
| 3     | Requires privileged authenticated access or multiple plausible preconditions; controls are partial.                                        |
| 4     | Requires ordinary authenticated access, one common precondition, or compromise of a low-privilege component; barriers are weak or partial. |
| 5     | Reachable without authentication or with routine access and no meaningful verified barrier.                                                |

Choose the highest applicable impact anchor:

| Score | Observable anchor                                                                                                 |
|-------|-------------------------------------------------------------------------------------------------------------------|
| 1     | Negligible security or operational effect.                                                                        |
| 2     | Localized, readily recoverable effect involving no sensitive asset or privileged action.                          |
| 3     | Limited sensitive-data exposure, integrity loss, privilege misuse, or recoverable service disruption.             |
| 4     | Broad sensitive-data exposure, high-impact privileged action, significant isolation failure, or prolonged outage. |
| 5     | Systemic compromise, irreversible critical-data loss, catastrophic isolation failure, or safety-critical impact.  |

Choose likelihood and impact explicitly. Assembly calculates `score = likelihood * impact` and maps it exactly:

| Score | Level      |
|-------|------------|
| 20-25 | `critical` |
| 12-19 | `high`     |
| 6-11  | `medium`   |
| 1-5   | `low`      |

Use only these threat statuses:

- `open`: residual risk remains and has not been accepted.
- `mitigated`: implementation evidence and the stated verification step prove the mitigation.
- `accepted`: an identified decision owner explicitly accepted the residual risk.
- `transferred`: a named owner or enforceable contract carries the risk.
- `unknown`: evidence is insufficient to determine current disposition.

Confidence is `0.0` to `1.0` and reflects evidence quality, not risk severity.

Before finalizing, compare threats with equivalent preconditions, controls, and impact. Apply the same likelihood and
impact anchors; when similar threats receive different values, record the material reason.

## 7. Review Claims Against Sources

Review claims against their sources in every mode, separately from structural validation. Never expand access
for this step. Use a supplied independent reconstruction or obtain one only on request. Report which method ran.

- **Independent review** needs a separate read-only reviewer, a second agent or a person, that you are
  authorized to use. Give the reviewer only the scope, exclusions, revision and authorized original sources.
  Have them reconstruct the material handoffs, principals, boundaries, guarantees, control enforcement points and
  unresolved facts with source locators, without access to the draft or your conclusions. Compare their result
  with the ledger both ways. You still own the source checks on findings and scores below.
- **Self-review** is all a single context can do. You already hold your own conclusions, so this is not a
  reconstruction; never report it as one. Re-open the cited location for every finding, credited control,
  `not-applicable` rationale, crossing exemption, and element or flow that rests on documentation alone. Judge
  each claim from what is there, not from memory.

In both, check what each cited source actually establishes. For each shared decision, verify that its
reason and citations hold for every member, not just a representative. Revisit unmapped source items,
guarantees without findings, unresolved cells, nested memberships and each effective trust crossing. Challenge
[unsupported inferences](./references/authoring.md#unsupported-inferences), duplicate claims, unproven control
credit and inconsistent scores. Record discrepancies by target or finding ID, source locator and reason.

Reconcile before delivery. Resolve contradictions by evidence precedence. Correct dependent coverage and scores,
record remaining unknowns and recheck changed claims. In `verify`, report differences without edits. If sources
were inaccessible, say which claims remain unchecked.

Report the review method and material corrections or gaps. An automated pass is not human approval or a
`triage` decision. Preserve actual decisions using the [disposition rules](./references/triage.md). Never mark
a model `verified` without both a recorded baseline and explicit human approval of the model diff.

## 8. Render the Selected Deliverables

Validate the reviewed ledger with [validate_analysis.py](./scripts/validate_analysis.py) before rendering.
Use the [bundled renderer](./scripts/render_analysis.py), never hand-edit or format its generated Markdown.
In `analyze`, follow the [standalone procedure](./references/authoring.md#standalone-markdown) and remove the
temporary ledger after rendering. For `formal-package` and `update`, follow the [package workflow](./references/packages.md)
and generate or refresh the sibling `.tm7`. If preflight leaves no approved CLI available, report the
package as incomplete; never fall back to `analyze`.
In `verify`, report discrepancies without rendering replacements.

The threat-model report covers document information and lifecycle; scope, exclusions, evidence baseline, assumptions and unknowns;
architecture, boundaries, elements, enumerated flows, assets and evidence-backed threat actors; STRIDE coverage; the threat register
with current controls, residual risk, status, mitigation and verification; prioritized recommendations; and validation results.
Include a separate controls inventory only when it adds information not already present in the register.

Keep the full topology aligned with the ledger. Use the report's **Architecture and Data Flows** section
for all memberships, boundary transitions, exemptions and ordered handoffs. Do not create a separate
architecture document or a second diagram. The `.tm7` is the diagram for native packages. Numbered
workflow steps describe one outcome at a time, not stable IDs or an ordering between branches.
Keep intentionally excluded or absent flows in scope and unknowns.

Select attack scenarios from open or unknown high/critical threats, ordered by score descending and then natural
threat ID. Include at most five distinct end-to-end paths and omit the section when no plausible high-impact path
exists; never add filler scenarios to reach a fixed count.

## 9. Validate Before Delivery

The ledger validator checks structure, references, topology, STRIDE coverage, statuses, scores and counts.
With `--root <repository-root>` it also rejects `source` evidence that cites a path which does not exist.
It cannot establish that a citation supports the claim. Do not substitute it for the source review.

For every retained package run [validate_package.py](./scripts/validate_package.py). After promotion verify
`--candidate` and `--final` byte equivalence. After all edits run
[validate_changed_packages.py](./scripts/validate_changed_packages.py) `verify` against the pre-edit snapshot.
Use the same approved CLI throughout. Do not report success with a failed check or missing required `.tm7`.

For automatic geometry use [manifest layout and recovery](./references/packages.md#layout-and-rebuilds).
After bounded recovery, deliver a valid draft **with** its `.tm7` and disclose remaining presentation
warnings. Label overlaps alone are not grounds to withhold it. Never waive semantic or structural
checks, change the assessment to fit the canvas, or treat a draft as visually verified.

Run compatible local formatting and stricter package gates when discovered. If a required validator cannot run,
report the artifact as `unvalidated`; do not silently substitute a weaker verdict.

Capture repeatable tool friction separately from product findings; recommend the smallest reusable fix, or report `None`.
