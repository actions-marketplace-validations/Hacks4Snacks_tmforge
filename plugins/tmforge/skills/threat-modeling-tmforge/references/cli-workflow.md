# tmforge CLI Workflow and Reference

Use the installed tool's `--help` output when it differs from this reference. Record version-specific differences
rather than guessing.

## Preflight and Discovery

Follow this skill's managed-launcher or explicit-CLI selection first. In the examples below, `tmf` is shorthand for
that chosen invocation, not another executable shipped by the plugin. For a managed binary, expand it to
`python3 "<skill-directory>/scripts/tmforge.py" --`. Check its status and obtain approval before provisioning a missing
binary; do not substitute a global CLI merely because the cache is empty. Then run:

```bash
tmf --version
tmf --help
tmf stencils
tmf properties
```

Use structured output when supported. Query narrower property or stencil views before authoring if the installed
version exposes filters. Property values are validated on write; use canonical values returned by the tool.

Truth rule: choose the evidenced value even when `properties` marks it with `*`. The marker means that a rule will
report the current posture. It does not authorize replacing the observed value with a more secure one. If evidence is
unavailable, represent the property as unknown when supported and record the unknown in the canonical analysis ledger.

## Machine-Readable Output

Prefer `--json` and parse the JSON structurally. Common shapes are:

```text
open --json                 -> .data metadata and counts
list <kind> --json          -> .data.items[]
show --id <guid> --json     -> .data object and properties
analyze --json              -> .data.ruleReports[] (rule-level reports/catalog)
threats --json              -> .data.threats[] (generated instances and triage state)
```

`analyze --json` rule reports are not per-object threat instances. Use `threats --json` for generated actionable
instances and `list threats --json` for the persisted register when supported.

Typical exit codes are `0` for no finding at the selected gate, `1` for a tool error, and `2` for findings. Treat exit
code `2` as valid analyzer output: retain and inspect the JSON rather than reporting a command failure.

When a core validator accepts `--tmforge`, provide the complete command string, not the shorthand `tmf` or a shell
function. For example: `--tmforge 'python3 "/absolute/installed-skill/scripts/tmforge.py" --'`. Quote paths containing
spaces. The wrapper preserves the caller's working directory, output streams, and CLI exit code.

Inside `--manifest-command`, quote the entire nested CLI value for the driver's second argument parse:

```bash
TMF='dotnet "/absolute/tools path/tmforge.dll"'
python3 /path/to/rebuild_package.py /path/to/package \
  --tmforge "$TMF" \
  --manifest-command "python3 /path/to/layout.py analysis.json --manifest model.tm.json --out model.tm.json --restarts 8 --seed 7 --tmforge '$TMF'"
```

The inner single quotes must reach the driver: `--tmforge $TMF` inside the command string fragments a multi-word
invocation even when the outer command string is quoted. This example assumes `TMF` contains no literal apostrophe;
for generated commands or arbitrary paths, build each argument list with Python `shlex.join`, including the nested
CLI argument. Do not repair quoting by blindly joining argv tokens, which loses path boundaries.

## Existing Model Baseline

Before deciding whether an existing artifact is current or modifying it, run the installed equivalents of:

```bash
tmf open <model.tm7> --json
tmf list boundaries <model.tm7> --json
tmf list components <model.tm7> --json
tmf list flows <model.tm7> --json
tmf render <model.tm7> --plain
tmf analyze <model.tm7> --json
tmf threats <model.tm7> --json
tmf list threats <model.tm7> --json
```

Use [bulk property readback](#bulk-property-readback) for every material object and flow. Names containing words
such as "secure", "authenticated", "encrypted", or a protocol name are labels, not proof of the property.

Record the model title, page names, boundary/element/flow counts, stable IDs, generated-threat count, persisted-threat
count, and rendered boundary membership. Compare them to companion artifacts and current evidence. A scope or metadata
mismatch blocks a verified verdict.

On update, compare the candidate inventory with this original baseline as well as the ledger. Account for removals and
consolidations using the core skill's criteria and existing evidence and scope rationale; a lower count alone is neither
success nor failure.

## Bulk property readback

For each saved model, read all properties with one conversion to a fresh private temporary file:

```bash
tmf convert <model.tm7> --to tmforge-json --out <temporary-directory>/readback.tmforge.json --json
```

Read `elements` (including boundaries) and `flows` on every `diagrams` page, or at the top level only
when `diagrams` is absent. The top-level arrays otherwise repeat the first page. Match `id` to native
inventory GUIDs and compare `properties` with the source, including `Alias` and any `ReviewContext`.
Use `show --id <guid> --json` for a targeted inspection, not once per object. Discard the temporary file.
The projection does not carry the native knowledge base, workflow guide or full generated register.
Never promote it or use it instead of native analysis, threat lists, geometry or visual review.

## Declarative Manifest Workflow

The ledger's `labelStyle` decides the diagram name. With `"labelStyle": "name"`, ledger
`{"id":"F7","name":"Read records"}` becomes manifest `{"alias":"F7","name":"Read records"}`: the alias carries the
identity and the name is all the reader sees. With `"labelStyle": "id-and-name"`, the same flow becomes
`{"alias":"F7","name":"F7: Read records"}`. Use the same rule for elements and boundaries. Never put the prefix
inside the ledger's `name`. `models.parity` compares each diagram name with the one the ledger's style expects; for a
name-labelled ledger the verifier reads every object's `Alias` by GUID in one bulk readback.

To change a package's style on request, change `labelStyle`, give each manifest object the matching `name`,
and rebuild. If a name repeats on a page, ask before renaming it: `--baseline` reports a renamed object as a
reassigned ID. Regenerate any suppression sidecar, because its targets quote the diagram name. Aliases, GUIDs,
memberships and endpoints do not change.

In a ledger that keeps ID labels, page-local numbering is available. Ledger
`{"id":"F68","displayId":"F1","name":"Action results"}` becomes manifest
`{"alias":"F68","name":"F1: Action results"}`. The native `Alias` remains `F68`; only the visible prefix changes.
Declare pages and number every flow on an opted-in page from F1 without gaps or duplicates. Repeating F1 on another
page is intentional. The verifier resolves flow identity through its GUID and `Alias` property,
then checks the label, page and endpoints. Never infer the stable alias from a local label or native inventory order.
Without `displayId`, the existing `id + ": " + name` convention is unchanged.

The same convention applies to elements and boundaries: `{"id":"X28","displayId":"X2","name":"ARM"}` maps to
`{"alias":"X28","name":"X2: ARM"}`. Number `A`, `X`, `P`, `DS`, and `TB` independently per page. Native object GUIDs,
aliases, memberships and connector endpoints do not change. The verifier reads each opted-in object kind's aliases
by GUID, so repeating a local label on another page does not merge identities. Retain existing geometry for a
label-only update and check the resulting native labels and containment.

When a manifest is source, edit the alias-keyed manifest and generate a candidate:

```bash
tmf apply <model.tm.json> --dry-run
tmf apply <model.tm.json> --out <candidate.tm7>
```

When a validated ledger declares workflow paths, add `--workflow-ledger <analysis.json>` to `apply` (including
dry-run) to embed them. For an existing native file, use `tmf import-workflows <source.tm7> --ledger <analysis.json>
--out <new-guided.tm7>` after native authoring is finished. The importer refuses to overwrite an existing file.
Check that the selected CLI advertises these options; an older binary cannot deliver a standalone guide. The ledger
remains authoritative, but Studio reviewers can open the guided `.tm7` without attaching it.

Use `export` only to bootstrap a manifest from an existing direct-mode artifact:

```bash
tmf export <model.tm7> --out <candidate.tm.json>
tmf apply <candidate.tm.json> --dry-run
tmf apply <candidate.tm.json> --out <candidate.tm7>
```

Do not migrate authoring modes during an unrelated update. If migration is requested, validate semantic parity by
comparing inventories, properties, rendered boundary membership, generated threats, and persisted triage before and
after conversion.

## Imperative Authoring Workflow

Use imperative verbs only when direct mode is established or a declarative command is unavailable. Discover exact
stencil IDs and properties first. For an update, copy the existing model to the candidate path and modify the copy by
existing GUID; do not run `new` or recreate retained objects. The creation example below applies only to new models.

```bash
tmf new <candidate.tm7> --name "<scope> threat model" --json
tmf add --stencil <boundary-stencil> <candidate.tm7> --name "TB1: <boundary>" --json
tmf add --stencil <element-stencil> <candidate.tm7> --name "P1: <process>" --json
tmf connect <candidate.tm7> --source <guid> --target <guid> --name "F1: <flow>" --json
tmf set <candidate.tm7> --id <guid> --property <key>=<value> --json
tmf show <candidate.tm7> --id <guid> --json
```

Capture GUIDs from JSON output. Never transcribe or generate them manually. Address updates and removals by GUID, then
read the affected object back.

Add boundaries before their children and place elements deliberately. Trust-boundary crossings are often computed
from geometry.

## Diagram Legibility

A diagram is an argument, and one a reader cannot decipher argues badly. Three properties of the Microsoft Threat
Modeling Tool's drawing surface decide whether a generated model is readable, and none of them is discoverable from
the manifest:

1. **A flow's name is drawn as one unwrapped line, centred on its connector.** Its width is a function of its text
   (roughly 7 units per character), not of the shapes it joins. A fifty-character name is wider than a whole
   boundary column and prints across whatever it passes over.
2. **The canvas is bounded and taller than it is wide** — shapes are clamped past `(1890, 2090)`, connector points
   past `(1990, 2190)`. The tool clamps out-of-range shapes when it loads the file, piling them on top of each
   other, so a diagram cannot be made legible by spreading it sideways. Grow it downwards.
3. **Several labels can appear on one line even when their text does not overlap.** Sliding labels along the
  same straight segment does not separate the arrows. Native automatic placement uses distinct curve lanes for
  named flows sharing endpoints, including flows going in opposite directions.

Consequences for authoring:

- **Leave a clear path between the actual endpoints.** Place the primary handoffs in reading order within their
  evidenced trust boundaries. Put branches beside the step they serve; leave an empty row or column for long
  returns and space around a hub for distinct incoming and outgoing arrows. For example, if `API -> Worker`
  passes through an unrelated store, move the store to a free slot in its own boundary and check its incident
  flows too. Do not redraw the transfer as `API -> Store -> Worker`. A visible line crossing in empty space is
  preferable to a route that makes a third resource look like a participant.
- **Use the fewest bends that clear the obstacle.** Keep a clear direct route straight. In Studio, when placement
  alone is insufficient, select the flow and double-click a segment to add a waypoint. For a detour around a row
  of resources, put a corner before and after the row in the same empty lane. Keep each segment, label and
  arrowhead clear of unrelated shapes and boundary titles. A waypoint is a turn, not an element or a handoff.
  Studio saves the corners in its embedded `.tm7` layout; Microsoft Threat Modeling Tool draws the native
  connector instead. Manifest flows have no `waypoints` field: adjust the boxes in the authoritative manifest
  (or the inputs that generate them) and reapply. Do not rely on editing the generated sibling or on Studio-only
  corners to fix a native-view obstruction.
- **One architectural handoff, one arrow.** Reuse a connector for equivalent retries. Keep `Submit order` and
  `Cancel order` separate when they change authority or state differently, even if their endpoints and
  STRIDE decisions match. An empty acknowledgement that
  only confirms receipt needs none of its own; a reply disclosing order details has its own reverse connector.
  Follow the primary path on the rendered page, then the branches. Each label should sit beside its own route, clear
  of shapes, boundary titles, and arrowheads. Separate parallel or opposing routes if their labels could be swapped
  without the reader noticing; a clean overlap count alone cannot establish that the diagram reads correctly.
- **The flow name is a label, not a sentence.** Write a terse phrase, after the display ID (stable ID by default) unless the ledger labels by name. Keep the bare phrase in the ledger and the why in `reviewContext`, backed by the object's `evidenceIds`. The matching manifest key is `props.ReviewContext`; keep the same text on the same alias. Ordinary layout preserves properties. For a ledger-owned narrative, add `--sync-review-context` to `layout.py --manifest` to copy it and clear that key wherever the ledger omits it.
- **Derive geometry; do not invent it.** Use the `strider-threat-modeling` skill's `layout.py` adapter with
  the same approved `--tmforge` command for previews and manifests. It maps ledger membership and label style
  to `tmforge layout --plan`. The engine packs nested groups, reserves title space, sizes gaps from labels,
  and wraps complete columns into rows. Follow the core skill's human-review layout policy:
  proportions are a soft preference considered alongside routing, not permission to simplify the architecture.
  Canvas limits and label clearance precede the combined crossing/proportion cost and connector length.
  Preview warnings are stderr diagnostics with exit `0`, so subprocess `check=True` is supported.
  Add `--strict` to return `1` on warnings; malformed input returns `2`. Seeded restarts explore alternate automatic
  cycle-breaking/layering, within-group order and grid widths. Equal output across seeds
  means no better candidate was found, not that the remaining crossings are unavoidable. More restarts may not help.
- **Let tmforge place new labels, then verify.** CLI authoring and structural `.tm7` exports try to place new flow
  labels clear of shapes and other labels by adjusting curve handles. This is not a guarantee that every label fits.
  A straight-line preview collision can disappear in the generated artifact; do not change evidenced names or flows
  merely to clear a prediction. Inspect the saved artifact, not just preview warnings.
  Preserving native saves retain existing connector geometry unless edited; they do not automatically tidy the model.
  `tmforge layout --check <model> --json` still exits `1` on overlaps. A valid `layout` response with
  positive `data.labelOverlaps` and matching `data.overlaps` is a presentation warning for a draft.
  Do not ignore an arbitrary nonzero exit, malformed output or failed structural check.
- **Check the line as well as the label.** Neither a clear label nor a low connector-crossing count rules out a
  line through a resource. `apply` tries to route around unrelated components without moving the boxes.
  When available, inspect `data.obstructedRoutes` and `data.routeObstructions` in `layout --check --json`:
  these are advisory, so exit `0` alone does not mean the routes are clear. Resolve each `diagramId`, `flowId`
  and blocking `shapeIds` against the native inventory. If these fields are absent, use `read_geometry` from
  the core skill's `check_layout.py`. Compare the native curve (source, curve handle, target) with non-endpoint shapes,
  excluding its source and target by GUID. Boundary interiors are not obstacles: allow the intended crossing,
  but keep the line off the boundary title. After moving a shape or bending a line, recheck all affected routes
  in the saved candidate; inspect Studio separately when relying on waypoints.
- **Use explicit page-local views when wrapping is insufficient.** Declare ordered `pages` with stable `PG1`, `PG2`
  IDs and unique names in the ledger, then assign every boundary and element a `pageId`. Flows inherit the shared
  endpoint page; cross-page connectors are rejected, not dropped. Split only where no material flow crosses the
  split and every boundary keeps its members. If a split would sever a handoff, keep one native page and use the
  report's ordered workflow tables for focused views. Do not clone endpoints, merge material flows, or drop a branch to make a page fit.

For an existing alias-keyed manifest, refresh geometry without rewriting its controls or stencil selections:

```bash
python3 <strider-threat-modeling-skill-directory>/scripts/layout.py analysis.json --tmforge '<complete command>' --manifest model.tm.json --out candidate.tm.json
python3 <strider-threat-modeling-skill-directory>/scripts/layout.py analysis.json --tmforge '<complete command>' --page PG1 --json
```

The refresh maps ledger page IDs to manifest `pages[].alias` and `page` on boundaries/elements. It updates all pages;
`--page` is a preview selector by ID, name, or one-based index. `--json` always returns a `pages` array with
each page's alias-to-box map, geometry and warnings. A single unnamed page has `id: ""` and `name: "Diagram 1"`.
Manifest refresh refuses inventory, name or endpoint mismatches and preserves properties. With `--strict`,
warnings leave an existing output untouched.

Use `--manifest` for automatic placement, not just preview boxes. After a temporary apply, label collisions
trigger one native retry with eight restarts and seed 7. An explicit `--restarts` budget replaces that retry.
The adapter compares the saved diagrams using the same CLI, including `diff --json` for structural and
trust-crossing parity. A page may grow within canvas limits if it clears all label collisions. Crossings,
route obstructions and combined proportion/crossing cost must not regress on any page. Do not manually
cycle through seeds or rerun the assessment for cosmetic issues.

When invoking layout via `rebuild_package.py --manifest-command`, that command runs in candidate staging cwd.
Keep package input/output paths relative (for example `--manifest model.tm.json --out model.tm.json`); absolute
owned-package paths bypass staging. Use an absolute script path, and regenerate `analysis.json` before the rebuild.
The command is argv, not shell syntax; put multi-step generation in a wrapper script. Missing or unchanged staged
manifest output fails by default; `--allow-unchanged-manifest` explicitly permits an intended byte-identical rebuild.
Evidence-claim, baseline, scope-reference, or prose-only ledger edits commonly leave the manifest unchanged: add
that flag after confirming the edit does not affect generated properties. The command and all downstream checks
still run. There is no universal manifest-relevant ledger projection for custom commands: evidence changes can
alter encoded controls, and generators can also depend on external files or configuration.

Without `--plan`, `--labels` or `--check`, `tmforge layout` rearranges the whole diagram. Newer versions are trust-boundary aware — every component keeps the
boundary it was inside, each boundary is resized around its members, and columns wrap instead of running off the
canvas — but older ones move elements while leaving boundaries where they are, which lands elements outside the
boundary they belong to and is a semantic regression, not a cosmetic one. Do not assume which you have: run
`tmforge layout --help` and treat the presence of `--labels` as the signal, and compare rendered membership before
and after whenever you rearrange. On a model with deliberate placement, prefer `tmforge layout --labels`, which
adjusts automatic routes and labels without moving shapes or endpoints.

Carry geometry in the manifest, where it is reviewable and reproducible. Use `x`, `y`, `width`, and
`height`; current manifest preflight rejects unknown fields such as `left`, `top`, `posX`, `posY`, and nested
`position` rather than silently ignoring them. Older binaries can differ, so verify serialized placement.
Resolve the layout generator and checker from the
loaded `strider-threat-modeling` skill's bundled resources. Use the generator to derive geometry from the ledger and
the checker to confirm the result. Canvas overflow, overlapping shapes and false trust membership fail.
The unified verifier reports residual label collisions, hidden labels and obstructed routes as draft
warnings. Keep the valid draft and its diagram together; report readability separately from lifecycle approval.

If a full re-layout is genuinely unavoidable, compare rendered membership and analyzer crossings before and after and
reject any semantic change.

## Property Mapping

Interrogate the installed property schema. Common property families include:

- processes: authentication, execution identity, isolation, input/output validation;
- stores: credential/log storage, encryption, access control, backup, integrity;
- flows: protocol or local channel, port, transported data classification;
- external entities: self-authentication and identity mechanism; and
- audit stores: log-data marker, integrity/signing, retention, encryption, access control.

Set a property only when the evidence ledger supports it. Preserve observed weak values. Do not create an audit store,
identity control, encryption property, fixed port, or validation behavior solely to suppress a finding.

Some security semantics cannot be represented by a topology property, including many identity-binding,
authorization-scope, freshness, replay, business-logic, and recovery guarantees. Keep those as manual STRIDE findings
in the canonical ledger rather than forcing an unrelated property.

## Generated and Persisted Threats

Run analysis before persistence:

```bash
tmf analyze <candidate.tm7> --json
tmf threats <candidate.tm7> --json
```

For each generated instance, either:

1. correct an inaccurate model property using evidence;
2. retain it as a real weakness and mirror it in the canonical STRIDE ledger; or
3. accept/suppress it only with a specific justification supported by the local convention.

Persist generated threats only after review and only when the convention requires it. Generation is additive and may
retain older manual or triaged entries. Review standing with `list threats`; `threats --remove-stale` keeps triaged
entries unless explicitly forced and refuses when a stored entry's rule was unavailable. Do not rebuild a model merely
to clear findings: that can discard author-owned decisions. Native Studio deletion intentionally removes threats scoped
to deleted objects, flows, or pages, including their decisions; unrelated and model-wide entries remain. Inspect the
register after topology changes and preserve the source/version history for recovery.

### Suppression Sidecars

A suppression sidecar records the accepted findings. Its shape is:

```json
{"files": [{"file": "<model>.tm7",
            "suppressions": [{"rule": "TM1014",
                              "model": "Diagram 1",
                              "target": "<analyzer target descriptor>",
                              "justification": "<why this posture is accepted>"}]}]}
```

Three details cause silent, not loud, failures, so confirm each one rather than assuming:

- **`file` resolves relative to the sidecar's own directory**, not the working directory. Keep the sidecar beside the
  `.tm7` it describes.
- **`model` is the drawing-surface name, typically `Diagram 1`, not a path.** A path produces
  `TM0001: names drawing surface [...] but no such surface exists` and the entry is skipped while the file still parses.
- **`target` must match the analyzer descriptor exactly, including its trailing `ID=<guid>`.** Those GUIDs derive from
  the element alias and survive geometry changes, so a sidecar keyed to them stays valid across relayouts.

The analyzer emits two target line shapes. A sidecar built by matching only one silently loses the other half of the
findings, and the run still reports success:

```text
Kind [NAME (Generic Process) ID=<guid>]      # bracketed form
The NAME (Generic Process) ID=<guid> ...     # inline form
```

Generate the sidecar rather than transcribing it, which handles both shapes and proves the result covers every finding:

```bash
python3 <strider-threat-modeling-skill-directory>/scripts/generate_suppressions.py <model>.tm7 <justifications.json> \
    --out <model>.tm.suppressions.json --verify
```

Resolve the script from the bundled sibling `strider-threat-modeling` skill, not from `PATH`
or the analyzed repository's skills directory.

`--verify` re-runs the analyzer with the sidecar applied and fails unless the residual finding count reaches zero, so
an entry that parsed but never matched is reported instead of assumed effective. The generator's justification-map
contract uses rule and the **bare ledger name**, not ledger ID or the prefixed display name, for example
`{"TM1014":{"Snapshot volume":"Evidence-backed justification"}}`. ID-labelled targets require a colon,
as in `DS1: Snapshot volume`. For a name-labelled ledger add `--label-style name`, which takes the whole
diagram name as the lookup key; the rebuild driver adds it from the ledger. The generator preserves the
original analyzer descriptor byte-for-byte, including named pages and subtype stencils.
Preserve ledger IDs across updates; this lookup convention is not permission to renumber them when inserting an element.

## Candidate Validation

Run every available check below against the candidate:

```bash
tmf open <candidate.tm7> --json
tmf list boundaries <candidate.tm7> --json
tmf list components <candidate.tm7> --json
tmf list flows <candidate.tm7> --json
tmf convert <candidate.tm7> --to tmforge-json --out <temporary-directory>/readback.tmforge.json --json
tmf render <candidate.tm7> --plain
tmf analyze <candidate.tm7> --max-severity error
tmf threats <candidate.tm7> --json
tmf list threats <candidate.tm7> --json
tmf layout --check <candidate.tm7> --json
```

Use a stricter discovered local gate when it exists. If intentional findings remain, ensure the local suppression or
acceptance mechanism carries a justification and the canonical STRIDE ledger contains the corresponding risk.

Compare candidate and source inventories. Explain every addition, removal, rename, property change, boundary crossing,
generated finding, and persisted entry. Promote the candidate only after semantic parity checks pass.

After promotion, rerun the same checks against the final path. A validated temporary file does not prove that the
promoted artifact is identical or readable.

## Optional Reports and Conversion

Use only commands exposed by the installed version, for example:

```bash
tmf analyze <model.tm7> --reportFolder <report-directory>
tmf report <model.tm7> --out <report.html> --json
tmf convert <model.tm7> --to <supported-format>
```

Generated reports and conversions are outputs, not semantic sources. Validate converted artifacts separately when the
user intends to rely on them.

## Launcher troubleshooting

The managed launcher supports Linux (glibc), macOS and Windows on x64 and arm64. It extracts only the expected
executable and makes no `PATH`, system installation or .NET runtime changes. Missing or modified cache entries
fail with an installation hint; follow the [approval procedure](../SKILL.md#locate-the-tool) before installation.
Use `--cache-dir` before `--` to select a private writable cache outside the plugin, consistently for every invocation.

On Windows the default is `%LOCALAPPDATA%\tmforge\copilot` (or `%USERPROFILE%\AppData\Local\tmforge\copilot` when
`LOCALAPPDATA` is unset or empty). `--status` reports the full binary path without creating it. A permission error
naming `C:\` can refer to an ancestor check, not the download destination. Do not elevate or grant write access to
the drive root. If the launcher or baseline validator reports an unsafe ACL, inspect the named path and use a
private cache (`--cache-dir`) or baseline directory (`--state-dir`) with trusted ancestors.

On macOS, unsigned or unnotarized does not necessarily mean quarantined. If execution is blocked, record the actual
error and inspect the exact cached binary's `com.apple.quarantine` attribute with the system `xattr` utility. Do not
infer quarantine from a killed process alone. Download approval is not approval to remove quarantine: leave any
exception to explicit user approval and local security policy. Never clear attributes automatically, remove
`com.apple.provenance`, disable Gatekeeper, or bypass a malware alert or organization-managed restriction.

## Troubleshooting

- **Invalid property value**: query the exact property schema and use the evidenced canonical value. Use force only
  when intentionally preserving an out-of-schema observed value and document why.
- **Unexpected boundary crossing**: inspect geometry and rendered membership; do not suppress the rule before checking
  placement.
- **Property command succeeds but value is unchanged**: read it back with `show`; export/apply a clean candidate when
  direct mutation is unreliable.
- **Protocol or port finding on local communication**: use the discovered local-channel property only when evidence
  proves the communication is non-networked.
- **Missing audit finding**: add an audit store only when implementation evidence proves the records exist; otherwise
  retain the finding or unknown.
- **Analyzer exits with findings**: preserve structured output and inspect generated instances; do not retry as though
  it were a transient tool failure.
- **Stale persisted threats**: regenerate cleanly or remove stale entries, then list the register and compare object
  references with the final topology.
- **Rendering is visually compressed**: use semantic inventories and properties as the correctness source; rendering
  is a topology sanity check.
- **The model is unreadable in the Microsoft Threat Modeling Tool**: inspect `tmforge layout --check <model> --json`
  and the page-aware layout checker. Use automatic manifest recovery for generated geometry. For hand-placed
  shapes, try `--labels` on a copy and keep it only if it improves the saved result without a semantic change.
