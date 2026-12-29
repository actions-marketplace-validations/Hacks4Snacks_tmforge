# Threat Model Forge for VS Code

View threat-model diagrams, review security findings, and edit model files without leaving VS Code.

## Get Started

1. In desktop VS Code 1.138 or later, install **Threat Model Forge** (`hacks4snacks.tmforge`) and open a trusted workspace.
2. Open a `.tm7` or `.tmforge.json` file, or run **Threat Model Forge: New Model** to start a JSON model.
3. Choose **Analyze** to review findings. Use VS Code's **Save** command to keep your edits.

For offline installation, download the VSIX from the
[GitHub release](https://github.com/Hacks4Snacks/tmforge/releases) and run
**Extensions: Install from VSIX...** in the Command Palette. Reload the window after updating.

Use **Threat Model Forge: Open Studio** or **Reopen Editor With** to switch a model from the
text editor to Studio.

## Create with Copilot

In a trusted workspace, open a diagram and choose **Copilot** beside Studio search. Right-click an
object or flow to ask about it, or choose **Explain** on a finding. **Edit** previews names and
property changes. Choose **Edit entire model** to share all pages, properties, notes, workflows,
analysis settings and threat decisions and propose changes to them. For example, ask Copilot to
insert a queue, reconnect a flow and repair its workflow steps together. Expand each change to
compare the old and new values. **Draft** proposes a new page from a description or attached files.
Only **Accept** applies a validated proposal. Use **Undo** to reverse it. VS Code handles model
permissions and GitHub sign-in; this panel needs no local Copilot server or CLI.

With GitHub Copilot Chat enabled, use the normal **Agent** mode and invoke the bundled **tmforge-vscode** skill:

> /tmforge-vscode Create a draft threat model for this service. Use the current implementation as evidence and keep unknown controls explicit.

Review the draft in its **Untitled** tab, then **Save** it with a `.tmforge.json` filename.
To update an existing model, open it first. Changes use the current document, including unsaved edits,
and support Undo. The tools do not explicitly save; VS Code's **Auto Save** setting still applies.

The four tools are available to Copilot's general agent: `#tmforgeCatalog`, `#tmforgeCreateModel`,
`#tmforgeInspectModel`, and `#tmforgeUpdateModel`. Inspection and updates only access already-open
model documents. Chat results are limited to 1 MiB; larger models remain available in Studio.

Only tmforge tools check model revisions and validate edits. The skill does not restrict other Copilot tools.

Set `tmforge.copilot.enabled` to `false` to disable the panel and these contributions. Studio and local analysis
continue to work without Copilot. If the skill is missing, check that Copilot Chat and agent mode are
available under your organization's policy, the workspace is trusted, and the integration is enabled.

## Review Findings

**Problems** updates on open and save. To check unsaved changes, run **Threat Model Forge: Analyze
Model** or choose **Analyze** in Studio. In Studio, select a finding to frame its subject and inspect
it. In Problems, findings identify the file, rule, and element rather than a source line.

## Edit Model Files

Studio supports stencil-based drawing, connections, properties, multiple pages, layout, analysis,
threat triage, comparison, and reports. See the
[Studio guide](https://github.com/Hacks4Snacks/tmforge/blob/HEAD/docs/studio-guide.md) for the editing controls.

Use VS Code's normal **Save**, **Save As**, **Undo**, and **Redo** commands. Canvas edits mark the
document as unsaved; opening or analyzing it does not change the file. **Open source** switches
to text editing. Source edits and changes in another editor update the canvas. Invalid source pauses
visual editing until the XML or JSON is corrected.

**Open File** opens `.tm7` and JSON models directly. Importing another format creates a separate
unsaved `.tmforge.json` model after conversion review, leaving the original untouched. **Export** lets
you choose a destination for an interactive HTML model, printable assessment, diagram, analysis findings,
or a copy under **Model formats**. URL sharing is not supported in the extension.

## Native TM7 Files

Editing a `.tm7` keeps it in its original format. Saves preserve unrelated native content, including
the embedded template and existing threat data. New edits extend the template when needed. Deleting
an element, flow, or page also removes its dependent threats and decisions; **Undo** restores them.

Opening a native file or saving without changes leaves its bytes unchanged. Edited saves may change
XML formatting. Exporting a native `.tm7` copy retains the current document, including unsaved edits;
exporting to JSON or another format shows any conversion warnings.

Native line trust boundaries are retained but are not drawn on the Studio canvas. Models containing
them show a warning because canvas analysis may omit their crossings. Deleting a page removes its
hidden objects as well.

If opening a TM7 reports only unattached or cross-page flow endpoints, **Review recovery import**
offers **Import recovery copy**. The listed broken flows and their scoped threats are omitted from
a separate, unsaved JSON draft. The original TM7 stays unchanged; use **Save** to choose a new
`.tmforge.json` destination. The copy does not retain native-only data such as the embedded template
or full generated register. Review the warnings and the original before relying on its analysis.
Malformed XML, duplicate identities and input limits cannot be overridden.

## JSON Editing

JSON completion and structural validation are available for:

- Model manifests: `*.manifest.json` and `*.tm.json`.
- Rule packs: `*.tmrules.json`.
- Suppression files: `*.suppressions.json`.

Version 2 rule packs have full schema validation; older rule-only files have basic structural hints.
These editing hints do not run custom rules or apply suppressions to a model.

## Supported Workflows

Desktop and remote development workspaces are supported. Browser-only VS Code and virtual
workspaces are not supported.

Studio analysis uses tmforge's built-in rules and respects the model's disabled-rule selections.
In Studio, **Analysis Rules** can load a custom JSON rule pack for the current document session.
Reload that pack after restarting VS Code; packs are not automatically read from the workspace.
A model that expects an unavailable pack reports an error. Suppression files are not applied by
the extension; use the tmforge CLI for suppression workflows.

Models can contain up to 32 pages, 1,024 elements, and 2,048 diagram lines, with a maximum file size
of 8 MiB. More complex models may exceed processing limits. Analysis requests time out after
30 seconds; choose **Analyze** to retry.

## Privacy

Analysis runs on your computer or, when using remote development, on your remote host. The extension
does not send model contents to a separate analysis service.

When you use Copilot, repository evidence, model content returned by tools, and findings become
part of the conversation and may reach your selected model provider. Use only material you are
authorized to share. Using Studio without Copilot does not send the model to that provider.
For the embedded panel, review **Context sent to Copilot** before sending. It includes selected
model data, any enabled conversation history and the contents of explicitly attached files.
The panel does not run tools or scan your workspace. The webview keeps up to 20 completed
exchanges for this document, including review outcomes, outside the model file. **Clear chat**
removes the local conversation. Reopening the webview does not restore pending approvals.

## Support

Report problems or request improvements in
[GitHub Issues](https://github.com/Hacks4Snacks/tmforge/issues). Include the extension version,
VS Code version, operating system, and the error message. Use a minimal, sanitized model when a
reproduction is needed; do not attach confidential architecture or credentials.
