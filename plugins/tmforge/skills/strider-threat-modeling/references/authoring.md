# Ledger authoring and examples

Use the [schema](../assets/analysis.schema.json) and [example ledger](../assets/analysis.example.json) for
field shapes. Examples illustrate the format, not facts about the system under review.

For `source` evidence, `reference` is the file's path relative to its repository root. Put the symbol, key or
line range in `locator`. Cite a file outside the reviewed repositories by URL. The validator's `--root` option
rejects a `source` path that does not exist.

## Work incrementally

In `formal-package`, `analyze` and `update`, edit one private `work.json` in the session directory outside
the package. On update, start from the existing ledger, preserving its IDs, evidence and review decisions.
In `verify`, read the original without creating a working copy. Do not write a custom generator or a second
architecture document.

1. Save scope, revision, evidence claims and locators with the first source batch. Add source inventory items
   as you find them. Leave unfinished mappings absent rather than inventing exclusions or unknowns.
2. Save the architecture as each path is traced. Reconcile the inventory, placements, handoffs and guarantees
   before assessing threats. Assign stable IDs to the sorted inventory; never renumber an established ID.
3. Group decisions by their supporting evidence before writing rationales. Record findings and their
   applicable coverage together. Check progress after each batch. On resume, confirm the source revisions
   still match and revisit affected decisions. This does not replace the final review against original sources.

```bash
python3 <skill-directory>/scripts/validate_analysis.py <work.json> --progress
```

This read-only work list is **not** validation. `coverageCounts.recorded` counts distinct required cells
with a disposition, not completed assessments. The following lists use target IDs and STRIDE letters
(`"F1": "TR"` means Tampering and Repudiation on F1). A cell can have more than one issue.

- `missingCoverage`: no disposition. `missingFindings`: applicable but no linked finding matches both
  target and category. Finish the finding or reassess the decision; never invent a finding to clear the list.
- `conflictingCoverage`: duplicate or out-of-scope cells, mismatched finding links, or findings contradicting
  a `not-applicable` or `unresolved` decision.
- `incompleteCoverage`: missing rationale, missing or unknown evidence, or an unresolved question without
  a decision for this category. Recorded unknowns still count in `unresolvedCoverageCount`.

Check `missingSections`, `unmappedInventory` and `unassessedGuarantees` too. `guaranteeIssues` explains
missing or invalid finding links by guarantee ID. Record `threatIds` explicitly on each guarantee, or
`[]` with a rationale. A shared target alone does not establish that a finding affects a guarantee.

Use the ledger fields in `work.json`, omitting mechanical values:

- Give endpoint memberships and evidenced exemptions; omit `crossesTrustBoundary`. When a path has
  `operations`, give each step's `flowId` and omit the duplicate `flowIds` list.
- Give each finding's ID, category, targets, likelihood and impact. Omit `area`, `score`, `level` and the
  top-level `summary`. Assembly sorts ID collections without assigning IDs or changing path or page order.
- Decide every coverage cell explicitly. Omit `coverage[].threatIds`: assembly links all matching findings
  separately for each target and category; other dispositions get `[]`.

### Record applicable coverage once

For each category, look for a shared security argument before drafting individual rationales.
Check each member: **would the same reason and cited evidence justify this decision for that target alone?**
Split where the principal, asset, trust crossing, preconditions, controls or impact change the argument.
Shared endpoints or a shared finding ID are not proof. Do not pool unrelated citations to make a group fit.
Use a single-target entry when its reasoning or evidence is unique. There is no grouping quota.

Only in `work.json`, a finding can carry a `coverage` array. Each entry explicitly declares **applicable**
for that finding's category. Prefer one entry without `targetIds` when all finding targets require coverage
and pass the check above. Give the rationale and its own `evidenceIds`, even when they match the finding's
evidence. For example (other required finding fields omitted):

```json
{
  "id": "EXAMPLEREQUE-T-001", "category": "T", "targetIds": ["F1", "P1"],
  "evidenceIds": ["E001", "E002"],
  "coverage": [
    {"rationale": "Changes to the request in transit alter the values the handler consumes.", "evidenceIds": ["E001", "E002"]}
  ]
}
```

Declare each cell **once**, even if several findings match. Another tampering finding on P1 alone needs
no second decision for P1. Assembly links both findings to P1 and only the first to F1.

When an exception exists, use **disjoint, non-empty subsets** of the finding's `targetIds`. Do not write
an all-target entry plus an override. For example, a quantity-integrity finding names F1, F2 and F3.
Create and amend share a request contract; batch import requires separate evidence:

```json
{
  "id": "ORDERS-T-001", "category": "T", "targetIds": ["F1", "F2", "F3"],
  "evidenceIds": ["E001", "E004"],
  "coverage": [
    {"targetIds": ["F1", "F2"], "rationale": "Create and amend both take the order quantity from the same caller-controlled request field.", "evidenceIds": ["E001"]},
    {"targetIds": ["F3"], "rationale": "Import takes the quantity from a batch row, so modifying that column changes the submitted order.", "evidenceIds": ["E004"]}
  ]
}
```

A finding without `coverage` does not decide any cell. Assembly removes the nested entries from findings
and writes the normal top-level `coverage` matrix to `analysis.json`.

### Other decisions and assembly

Keep `not-applicable` and `unresolved` decisions in top-level `coverage`. Prefer `targetIds` for a
shared evidence-backed exclusion or one `unknownId` that decides the **same category** for every member.
Use `targetId` for an exception. Top-level applicable groups also work when no single finding names
the whole group or when retaining existing decisions. For example, one shared question:

```json
{"targetIds":["F1","P1"],"category":"S","disposition":"unresolved","unknownId":"U001"}
```

Assembly expands that row into two cells. It never fills unassessed cells, chooses a disposition, assigns
control credit or supplies evidence. Conflicting or overlapping rows fail validation. Supplied values are
checked, not silently corrected. On update, omit obsolete computed values so they can be recalculated.

```bash
python3 <skill-directory>/scripts/validate_analysis.py <work.json> --assemble <staging-directory>/analysis.json \
  --root <repository-root> --baseline <previous-analysis.json>
```

Use an existing private staging directory. Repeat `--root` for each reviewed repository and omit `--baseline`
for a new model. Only a successful full validation writes the separate ledger. Review the expanded decisions;
correct the working copy and reassemble if needed. Only `analysis.json` feeds rendering, native generation and
package checks. Discard `work.json` after delivery; it is not a package artifact.

## Reconcile sources and guarantees

Every ledger requires top-level `inventory` and `guarantees`. Start from the sources, not a copy of the model.
Review parallel-flow warnings against the sources. Matching assessments
do not prove equivalence, especially for same-zone flows with no required coverage. Use `reviewContext`
to explain a material distinction. Preserve uncertain distinctions and their stable IDs.

For each material item in a source diagram, document or implementation, record its source `name`,
`evidenceIds` (including a non-assumption source) and **one** of:

| Field | Meaning |
| --- | --- |
| `targetIds` | Stable IDs of the modeled boundaries, elements or flows. A single source item can map to several objects. |
| `excluded` | Specific reason it falls outside this workflow. |
| `unknownId` | A `U001`-style reference to the missing fact in `assumptions`. |

Group related details from the same source when their disposition is the same. Check every boundary and
material element and flow has a mapping. Check the reverse against the originals: a validator cannot notice
an item left out of both the inventory and the model.

For example, if a design references a separate identity bridge but only the receiver is available, request
the bridge contract or source path. Cite the design section and explain that the answer determines the
writer identity and crossing. If unavailable, use the same `unknownId` on the unavailable `scope.inputs`
entry, unresolved inventory item and any affected `unresolved` coverage cells. Set `kind: "unknown"` and
give a concrete `text` and `evidenceNeeded` in `assumptions`. A question that holds coverage open also says
[what its answer decides](#evidence-questions). Do not cite an unread file as evidence.

For each sourced security guarantee, record `id`, `statement`, `targetIds`, `evidenceIds` and `threatIds`.
Name the property, not a proposed control. Each linked finding must share a target. When there is no finding,
use `threatIds: []` and give the evidence-backed `rationale` for that assessment. Use `guarantees: []` if no
promise is established; record suspected requirements as questions instead. See the [worked ledger](../assets/analysis.example.json).

## Trace producers and handoffs

Resolve triggers from the wiring, not the job name. For example, when a controller watches an object, trace
the registration, filters and object writer. A change notification does not establish a direct call from
the writer to the controller. Follow configuration fields into their consumers, not just literal resource names.

- For `Gateway -> Queue -> Worker`, draw two transfers, even within a boundary. Do not draw `Gateway -> Worker`.
- When the worker initiates the dequeue, the data still moves `Queue -> Worker`. Label it `Consume queued order`
  and explain the initiating read in `reviewContext`, backed by the flow's `evidenceIds`. A separate request
  is warranted only when security-relevant, for example when it carries a credential. Do not infer push or pull.
- Reuse equivalent retries and routine polls. Omit an empty HTTP 202 that only confirms receipt; retain a
  scoped token or an acknowledgement that authorizes deletion as a material reverse flow.
- A retry with the same identity, asset, authorization and effect can reuse the same flow. Reserving stock
  and releasing it have different effects: keep them distinct even when the same worker calls the same
  service and the same finding covers both. For a read-modify-write, show the read result before the
  dependent write, reusing flow IDs and citing [operations](#paths-and-pages) in the order they occur.
- A request handler, a retry loop and a logging helper that run in one process under one identity are one
  process element. A callback listener in that process is its own element when it has its own entry point.
- A service reads a signing key and appends audit records through a database engine. Draw both stores:
  `Key table -> Service: Read signing key` and `Service -> Audit table: Record decision`, saying in
  `reviewContext` that the engine serves them. Draw the engine as its own element only for what it does itself,
  such as enforcing a row policy or calling a trigger. Do not add `Engine -> Key table` beside the read: that
  draws one handoff twice. Folding the tables into the engine instead hides where the key and the record live.
- A design explicitly says a cloud resource provider writes requests to the API server, but the repository holds
  only the controller that applies them. Draw `Resource provider -> API server: Submit request`, citing the document.
  Say in `reviewContext` that the provider is documented and not verified, and record an unknown for its identity
  and authorization. The same applies to the person the document says signs in with the granted access.

Name boundaries, elements and assets as the sources do, such as `Admission webhook` or `Redfish account service`,
and keep a generic role for `reviewContext`. Name flows with a short verb and asset, usually two to four words.
Keep protocol, field lists, evidence IDs and controls off the label unless a short qualifier distinguishes
material flows. Use optional `reviewContext` on boundaries, elements and flows to explain the trust change,
responsibility or purpose. Separate observed behavior, design intent and unknowns; cite the object's existing
`evidenceIds`. Keep finding descriptions for actual risks.

Set `"labelStyle": "name"` at the top level of a new ledger. Diagrams then show `Submit order` and tables show
`Submit order (F1)`. The name is the only label a reader sees on the diagram, so each boundary, element and flow
name must be unique on its page. Qualify a repeated name by what differs, such as `Read device credentials` and
`Read signing key`. Refer to objects by name, not ID, in descriptions, rationale and review context.
For diagrams using `F1: Submit order`, declare `"labelStyle": "id-and-name"`. On update, keep the
ledger's explicit style unless asked to change it.

## Evidence questions

An `unresolved` cell is a decision waiting on one missing fact. Write the fact once as an unknown and point
every cell it decides at it:

```json
{
  "id": "U003",
  "kind": "unknown",
  "text": "Whether the payment gateway verifies the worker's client certificate.",
  "evidenceNeeded": "The gateway's deployed TLS settings, or the client configuration that selects the certificate.",
  "evidenceIds": ["E014"],
  "decides": {
    "S": "With that check only the worker can submit a capture. Without it any host on the service network can pose as the worker.",
    "E": "With it captures carry only the worker's role. Without it a peer inherits that role."
  }
}
```

```json
{"targetId": "F6", "category": "S", "disposition": "unresolved", "threatIds": [], "unknownId": "U003"}
```

`evidenceIds` cites what raised the question, such as the line that names the unread settings. `decides` has
one entry for each STRIDE category whose cells reference the unknown and says what each answer would settle.
The cell itself carries no rationale or evidence. The report lists each question with the cells it decides,
the one that settles the most first.

| Situation | Record |
| --- | --- |
| One answer makes the category apply and another does not. | `unresolved` under that question. |
| The design or code already shows the category applies, but a control could not be observed. | A finding with status `unknown`. |
| No answer would make the category apply. | `not-applicable` with the evidence. |
| A documented system could not be inspected at all. | One question about that source, with a `decides` entry for each category it leaves open. |

A question such as "the deployment was not observed" is several questions. Split it by the fact that decides
each category: the channel's protection, the caller's identity, the audit record. Reuse a question across
targets only where the same answer settles them all.

## Unsupported inferences

After reconstructing a handoff from sources, separate what the evidence establishes from the conclusion
drawn from it. These examples illustrate reasoning errors, not findings to add to a model.

| Unsupported inference | What to check instead |
| --- | --- |
| The workload was assigned identity A, so the receiver saw A. | Trace the active client's credential selection and look for the principal recorded by the receiver. If only assignment is known, leave the effective identity unknown. |
| No writer was found, so an administrator must populate the store. | Check renderers, controllers and external producers. Use `producerRationale` for a known excluded writer. A missing writer is an evidence gap, not a human actor. |
| The repository does not implement the sender, so the workflow starts at the stored object. | Read the design documents, API types and comments for the system that sends the request and the people who use the result. Draw what a source names as documented and not verified. Record an unknown for the rest, including a requester no source describes. |
| Two pods share a Kubernetes namespace, so their traffic crosses no boundary. | Check the pods' network modes and actual network namespaces separately from namespace authority. Derive crossings from the endpoints' memberships on each axis. |
| The image includes a policy, so the request is protected. | Follow the startup command, bound listener and request handler to the enforcement decision. Distinguish a policy proven unused from one whose execution cannot be established. |

## Paths and pages

Every ledger declares `workflowPaths`. Reuse stable flow IDs in traversal order; each target must be the next
source. For example, two outcomes can share their first transfer:

```json
{
  "workflowPaths": [
    {"name":"Deliver order","flowIds":["F7","F2","F5"],"evidenceIds":["E003"]},
    {"name":"Return correction token","flowIds":["F7","F9"],"evidenceIds":["E004"]}
  ]
}
```

Show the primary path first. Add a branch for a distinct security outcome, not every execution variant. Cite the
ordering; timing or a shared dependency does not prove a transfer. Use `workflowPaths: []` when no path is
evidenced. An optional path `links` entry such as
`{"kind":"related-view","path":"Publish artifact","evidenceIds":["E003"]}` supplies context. Use `continues-on`
only when evidence establishes that execution resumes in the named path after the last step.

Add `operations` when a step does more than the flow name says, and always when a flow recurs. Give one
entry per step in the same order, each restating its `flowId` and citing the evidence for that operation:

```json
{
  "name": "Reserve stock and confirm the order",
  "flowIds": ["F4", "F5", "F6", "F7", "F4"],
  "operations": [
    {"flowId": "F4", "text": "Read the pending order.", "evidenceIds": ["E021"]},
    {"flowId": "F5", "text": "Ask inventory to reserve the requested stock.", "evidenceIds": ["E021"]},
    {"flowId": "F6", "text": "Return the reservation ID.", "evidenceIds": ["E022"]},
    {"flowId": "F7", "text": "Record the reservation on the order.", "evidenceIds": ["E022"]},
    {"flowId": "F4", "text": "Read the order again to confirm the update.", "evidenceIds": ["E023"]}
  ],
  "evidenceIds": ["E021", "E023"]
}
```

Here `F4` is the single flow `Order store -> Worker: Read order state`. The report links each operation
to its flow and supporting evidence. The flow links back to both visits, `1.1` and `1.5`.

For multi-page diagrams, declare ordered `pages: [{"id":"PG1","name":"Runtime"}, ...]` with unique names and a
`pageId` on every boundary and element. Flow endpoints must share a page. Use named paths within a connected
topology, never cross-page connectors, proxy nodes or skipped hops. Omit `pages` for a single diagram.

A ledger that keeps ID labels can use `displayId` for page-local labels:
`{"id":"F68","displayId":"F1","name":"Action results"}` shows
`F1: Action results`. Opt in per page and prefix (`A`, `X`, `P`, `DS`, `TB`, `F`); number every object of an
opted-in prefix contiguously from 1. Pages may reuse labels. Omission preserves the global label. Labels never
determine execution order, IDs, aliases, endpoints, membership, evidence, coverage or threat targets. Use
page-qualified review references and generated mappings; native checks read aliases by GUID. A name-labelled
ledger shows no ID to renumber, so it does not use `displayId`.

## Allocate IDs

For a new model, freeze the discovered inventory, sort it, then allocate:

| Inventory | Order | First ID |
| --- | --- | --- |
| Scope inputs | Precedence, then normalized `(kind, reference)` | `SI001` |
| Evidence | Normalized reference and locator | `E001` |
| Pages | Authored view order | `PG1` |
| Boundaries | Normalized `(parent ID, name)` | `TB1` |
| Elements | `actor`, `external`, `process`, `data-store`, then normalized `(boundary IDs, name)` | `A1`, `X1`, `P1`, `DS1` |
| Flows | Normalized `(source ID, target ID, name)` | `F1` |
| Assets | Normalized name | `AS1` |
| Guarantees | Normalized statement | `G001` |
| Threat actors | Normalized `(capability, name)` | `TA1` |
| Assumptions and unknowns | Normalized text | `A001`, `U001` |

For new threat IDs, derive `AREA` from the scope slug: uppercase it, remove non-alphanumeric characters, take
the first 12 characters and use `MODEL` if empty. Preserve an established area code on update. Sort new entries
by natural target ID, STRIDE order and normalized title. Allocate the next unused ID per category as
`AREA-S-001`, `AREA-T-001`, and so on.

On update, **do not reallocate the inventory**. Keep surviving IDs across edits, reordering and status changes.
Use the next suffix above the highest value in the model and Git history for each prefix. Append, then sort by
natural ID order. Allocation order differs from serialization: store elements in `A`, `DS`, `P`, `X` order,
then numerically within a prefix. Sort coverage by natural target ID and STRIDE order `S`, `T`, `R`, `I`, `D`, `E`.

## Standalone Markdown

In `analyze` mode, validate the temporary ledger and render it without companion links. Resolve
`<skill-directory>` to the installed `strider-threat-modeling` directory, not the `references` directory.
Repeat `--root` for each repository whose source the ledger cites.

```bash
python3 <skill-directory>/scripts/validate_analysis.py <temporary-analysis.json> --root <repository-root>
python3 <skill-directory>/scripts/render_analysis.py <temporary-analysis.json> --standalone-report <report.md>
```

Check that the standalone report includes the source reconciliation, boundaries, elements, directed flows,
named trust transitions, ordered path tables and any open evidence questions, then remove the temporary
ledger. No native tool is needed.
For a retained package use the [package workflow](./packages.md) instead.
