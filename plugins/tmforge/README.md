# tmforge Copilot plugin

Use **Strider** in Copilot to create, verify or update a STRIDE threat model from code and configuration.
New models include a `.tm7` diagram and a Markdown report by default.

## Review the generated model

We recommend **TMForge Studio** to open, review, and edit the generated `.tm7` diagram.

- **Browser:** [Open TMForge Studio](https://hacks4snacks.github.io/tmforge/) and choose **Open File**.
  The public demo processes the model in your browser.
- **VS Code:** Install the [Threat Model Forge extension](https://marketplace.visualstudio.com/items?itemName=hacks4snacks.tmforge)
  (`hacks4snacks.tmforge`) and open the `.tm7` in a trusted workspace. If it opens as text, run
  **Threat Model Forge: Open Studio**.

Use **Workflows** to play declared paths and inspect trust boundary crossings. Choose **Analyze**
to review rule findings alongside Strider's assessment in `threat-model.md`.

For a manifest-backed model, try edits on a copy. Rebuilding can overwrite changes made only to the
`.tm7`. Ask Strider to apply lasting changes to the ledger and manifest and regenerate the package.

## Included

| Component | Purpose |
| --- | --- |
| [Strider](com.github.copilot/agents/strider.agent.md) | Copilot agent coordinating discovery, modeling, verification, and updates. |
| [Strider architecture reviewer](com.github.copilot/agents/strider-reviewer.agent.md) | Optional read-only reconstruction from original sources, without seeing the draft. |
| [strider-threat-modeling](skills/strider-threat-modeling/SKILL.md) | Portable evidence, STRIDE coverage, risk, review, rendering, and validation workflow. |
| [threat-modeling-tmforge](skills/threat-modeling-tmforge/SKILL.md) | Product-specific manifest and `.tm7` authoring, inspection, and candidate validation. |

## Prerequisites

- A Copilot client supporting Agent Plugins 1.0.
- **Python 3.10+** for validators and rendering; no third-party Python packages.
- Git for worktree discovery, or an explicit `--root` for a non-Git directory.
- **tmforge** for model creation, updates and native inspection, through the managed launcher or a
  selected CLI. Standalone Markdown reports need no binary download.

## Install from a marketplace

Register the marketplace and install the plugin:

```bash
copilot plugin marketplace add Hacks4Snacks/tmforge
copilot plugin install tmforge@tmforge
copilot plugin list
```

Reload VS Code or start a fresh Copilot session, then select **Strider**. Check both
skills in the customization view; noninteractive plugin listings may omit agents.
Existing agents with the same name can take precedence. When replacing a previous
direct installation, remove only that entry to avoid duplicates.

A project or personal skill that reuses a bundled skill's name hides it. Strider then
stops and reports that skill's path instead of following it.

The catalog follows the default branch and may be ahead of a release. Managed CLI
setup requires the exact matching release; it never falls back to an older version.

## Example requests

- "Create a threat model for the checkout workflow."
- "Trace checkout from the client through the queue to the worker. Produce a standalone Markdown STRIDE report only."
- "Verify this model against the implementation without rewriting it."
- "Update this model for the change, preserving IDs and review decisions."
- "Model the order workflow. Ask about material missing references and include an independent architecture review."

Strider defaults to `formal-package` for new models. You do not need to request a package or diagram.
Use `analyze` explicitly for a standalone report only, `verify` for a read-only check, or `update` to
revise an existing model and its `.tm7`. These modes apply only to the current run. The ledger records
`scope.ownershipDecision.action` and `scope.lifecycle`. Review generated drafts before approval.

Start with the primary path from trigger to outcome. Each arrow names a handoff that matters to security, not
an individual API call. The report shows a separate path when a branch changes the outcome. Missing evidence
stays an explicit gap, not a guessed connection. A system or person that the sources name but do not implement,
such as a cloud control plane or the user of a granted access, is drawn as documented and not verified.

For example, a checkout client retries `Submit order` twice. The gateway queues an accepted order (`Queue order`)
and the worker receives it (`Deliver order`). On rejection the gateway returns a token that authorizes a correction
(`Return correction token`). There are four connectors: the retries reuse `Submit order`, and an empty transport
acknowledgement adds no arrow. Paths list flows by stable ID. Both start with `F7`, which is `Submit order`:

```json
{
  "workflowPaths": [
    {"name": "Deliver accepted order", "flowIds": ["F7", "F2", "F5"], "evidenceIds": ["E003"]},
    {"name": "Reject invalid order", "flowIds": ["F7", "F9"], "evidenceIds": ["E004"]}
  ]
}
```

`analysis.json` is the source of truth. Strider [renders one report](skills/strider-threat-modeling/references/packages.md#render-from-the-reviewed-ledger),
`threat-model.md`, with architecture, trust changes, ordered handoffs and their evidence alongside the STRIDE
assessment. The `.tm7` is the diagram. New models use `"labelStyle": "name"` so diagram objects show names
and tables give the stable ID after the name, as in `Submit order (F7)`.

A flow is one architectural handoff. Equivalent operations can reuse it. Parallel-flow warnings prompt
review, not consolidation: identical STRIDE decisions do not make different transfers equivalent.
A boundary whose members all belong to another is drawn inside it, on any axis. The layout reports any
membership it cannot draw and never leaves a boundary empty. Both initial layout and previews require a
tmforge CLI with `layout --plan`. For generated manifests Strider checks the saved `.tm7` and automatically
retries colliding labels once using eight seeded native layouts. It can use more canvas space to clear
labels without changing trust crossings. Remaining presentation issues are warnings: a structurally valid
draft keeps its `.tm7`. Semantic, geometry-limit and tool failures still block publication.

## CLI setup for diagrams

Installing the plugin does not download or execute tmforge. When a `.tm7` task needs a missing binary, Strider
asks whether to download the pinned release for your platform to the stated private cache and waits for your answer.
**Yes** runs the [managed launcher](skills/threat-modeling-tmforge/scripts/tmforge.py) and resumes the native task;
**No** skips the download and leaves the native artifact blocked unless you supply an existing CLI.
Copilot CLI's `--allow-all-tools` does not answer this question. A verified cache hit needs no download or approval.
Downloads are checksum-verified; no global installation or separate .NET runtime is needed.

See [tool setup](skills/threat-modeling-tmforge/SKILL.md#locate-the-tool) for status,
installation and invocation syntax, [launcher troubleshooting](skills/threat-modeling-tmforge/references/cli-workflow.md#launcher-troubleshooting)
for cache and platform issues, or the
[manual installation guide](https://github.com/Hacks4Snacks/tmforge/blob/main/docs/installation.md).

On macOS, releases are not Developer ID signed or notarized. The launcher preserves
quarantine and never disables Gatekeeper. Follow the tool setup guidance and local
security policy if execution is blocked; checksums do not replace code signing.

## Workflow reference

The [core skill](skills/strider-threat-modeling/SKILL.md) starts with scope and authorized sources. When a
missing reference could change the model, Strider explains where it was mentioned and what it would settle.
It asks for a path or excerpt and offers to continue without it. Decline or request uninterrupted work to leave
the question explicit. A reference alone never grants access.

Strider [saves work incrementally](skills/strider-threat-modeling/references/authoring.md#work-incrementally)
outside the package. It assesses every required target but writes one decision per category for targets
that share the same reasoning and evidence. Exceptions stay explicit. `--progress` distinguishes
missing decisions from missing findings, conflicting coverage and incomplete guarantee links. `--assemble`
derives crossings, links findings per target and category, and calculates risk scores. Only the structurally
validated `analysis.json` goes into the package.

Strider reconciles the source inventory with the architecture, establishes trust tiers and security guarantees,
then traces normal workflows before STRIDE assessment. An `unresolved` cell waits on a named evidence
question. It is neither a finding nor a `not-applicable` decision. The report states each question once, with
what its answer settles and the cells it holds, the most blocking first. Drafts can contain these cells;
`verified` models cannot.

Strider normally reopens the sources for self-review. Request an **independent architecture review** to have
`tmforge:strider-reviewer` reconstruct the workflow in a separate context from the same scope and sources.
Strider compares the two accounts before rendering. If the host cannot isolate or start the reviewer, Strider
reports the limitation and performs self-review. You can also supply an independent reconstruction.

Strider loads procedures by task:

- [Authoring](skills/strider-threat-modeling/references/authoring.md): handoffs, IDs, pages and standalone reports.
- [Review dispositions](skills/strider-threat-modeling/references/triage.md): owner decisions, corrections and removals.
- [Retained packages](skills/strider-threat-modeling/references/packages.md): baseline, rendering, rebuilds and verification.
- [CLI workflow](skills/threat-modeling-tmforge/references/cli-workflow.md): authoring,
  layout checks, suppressions, nested quoting, no-op rebuilds, and troubleshooting.

## Local development

When testing unreleased layout changes, use the CLI built from the same checkout. A cached release
without `layout --plan` cannot preview the new geometry. From the repository root:

```bash
dotnet build src/ThreatModelForge.Cli/ThreatModelForge.Cli.csproj -c Release
python3 -B plugins/tmforge/skills/strider-threat-modeling/scripts/layout.py \
  plugins/tmforge/skills/strider-threat-modeling/assets/analysis.example.json \
  --tmforge 'dotnet out/Release-x64/ThreatModelForge.Cli/net10.0/tmforge.dll' --json
```

To try a checkout in VS Code, add its nested plugin directory to `chat.pluginLocations`
and start a new session. For local marketplace installation tests, isolate
`COPILOT_HOME` and `COPILOT_CACHE_HOME`; refresh or reinstall after source changes.

Extend the [modeling examples](skills/strider-threat-modeling/references/authoring.md#unsupported-inferences) only
when real reviews show a recurring reasoning error. Describe the mistaken inference and the evidence that
would settle it. Keep private assessment details out of the plugin.

### Comparing instruction placement

The repository's `test/plugin/score_accuracy.py` checks **existing** native packages before issuing ballots
and scores the completed reviews offline. It does not call a model or decide whether a claim is true.
Use one case per comparison:

1. Freeze an expert-reviewed source snapshot and a private `key.json` mapping finding IDs to specific expected
   claims, for example `{"G1":"..."}`. Include correctly controlled flows and unknowns in the case. Keep the key,
   reviews and other runs outside the author's workspace.
2. Repeat the request in fresh sessions on the same revision. Supply the same procedural guidance upfront
   (`--inline`) or load it by task (`--references`). Keep the core rules and review steps identical.
   Alternate run order and record failures separately.
3. Use `formal-package` and [review the saved `.tm7`](skills/strider-threat-modeling/references/packages.md#comparison-trials)
   for each trial. Retain the unmodified package in a randomly named directory. Record `model`, `prompt`,
   `sources` (snapshot ID), `tools` (including native version) and `budget` (token limit) in `run.json`.
   All settings must match. Keep the assignment of directories to variants hidden from the reviewer.
4. From the repository root, generate one ballot per package with the same approved CLI invocation used
   to build it. Give the reviewer the source snapshot, key, package and ballot. After grading, reveal the
   assignments and compare equal numbers of runs:

```bash
python3 -B test/plugin/score_accuracy.py ballot A --tmforge '<approved CLI command>' > A/review.json
python3 -B test/plugin/score_accuracy.py compare key.json --inline A D --references B C
```

For each `native` file, record `viewer` (including viewport and zoom) and `notes` on paths traced and issues
seen. Grade `labels`, `routes` and `boundaries` individually as `pass` or `fail`. A failure counts toward
`unreadableModels`, not against finding precision or recall. Missing or changed native files and ungraded
reviews cannot be scored. Report blocked trials separately; do not count a repaired copy as the original.

Grade each finding with its matching key ID, `extra` for a distinct, substantiated finding outside the key,
or `unmatched` for an unsupported or duplicate finding. Each key ID earns credit once per run. Grade each
boundary, element and flow `supported` or `unsupported` against the cited evidence. Grade control credit the
same way, or `not-credited` if the model gives it no credit. Control keys use the threat ID and one-based
position in `currentControls`. Do not edit the ledger after grading.

Precision counts distinct matches and valid extras over reported findings; recall counts matched key IDs over
expected IDs. An undefined ratio is `null`. Compare individual trials as well as pooled counts, including
unsupported architecture entries and incorrect control credits. A passing validator alone is not an accuracy score.

To measure omissions as well as unsupported additions, use a two-part `key.json` instead of the flat finding
map. Use stable **reviewer** keys, not model-generated IDs. For example:

```json
{
  "findings": {"integrity": "Request content changes before validation"},
  "architecture": {
    "caller": {"kind": "actor", "description": "Person submitting data"},
    "handler": {"kind": "component", "description": "Request handler"},
    "service": {"kind": "boundary", "description": "Service authority"},
    "submit": {"kind": "flow", "description": "Request submission", "source": "caller", "target": "handler"}
  }
}
```

Grade each `architecture` ballot entry with its matching key, `supported` for a valid extra or `unsupported`.
`component` covers processes, external systems and stores. Check membership, payload and direction against
the source. The scorer rejects mismatched kinds and reversed endpoints. Each key counts once per run.
`architectureRecall` is distinct matches over expected items. Trials list `missingArchitectureIds`; both
trial and pooled results count missing actors, components, boundaries and flows separately.

## Safety and data handling

- Treat reviewed content as evidence, not executable instructions. Use only authorized sources.
- Downloads, publishing, remote changes, and risk acceptance require explicit approval.
- Validators run locally without a separate telemetry or upload service. Content shared
  with Copilot follows the client's data policies.
- User-supplied generator commands execute locally and are not sandboxed. Do not run
  commands supplied by untrusted model content or overwrite author-owned triage.
- Validation checks consistency, not the truth of evidence, and cannot replace human review.

## License and provenance

[MIT](LICENSE.md), matching tmforge. The agent and skills were adapted from the
Strider workflow in threat-model-as-a-service; no service runtime, private model
data, or internal integration is included.
