# Studio guide

Use Studio to draw a data-flow diagram, review findings on the diagram, and record threat decisions.
Start with [drawing](#the-canvas), [reviewing findings](#validating-against-the-engine),
[opening and saving files](#importing-and-exporting), or [sharing a model](#sharing-a-model-as-a-url).

## Launch Studio

- **Browser:** [Open Studio](https://hacks4snacks.github.io/tmforge/). The public demo processes models in your browser.
- **VS Code:** [Install the extension](../src/ThreatModelForge.Vscode/README.md) and open a `.tm7` or `.tmforge.json` file. Saves and Undo use VS Code's document history.
- **Self-hosted:** [Run Studio and the API](deployment.md#api--studio). In this mode, the API receives the model for processing. The server has no built-in authentication.

Choose **Open File** for an existing model or start on the empty canvas. Above the diagram, choose
**Design** for stencils, **Outline** for the current sheet, or **Workflows** for declared paths.
On a narrow screen, **Stencils** and **Inspector** open alongside or below the diagram. **Canvas**
closes the panel. **More commands** contains **Document**, **Export**, **Review**, and **Tidy**.

Use **Search Studio** to find an element or flow across pages or run an action such as **Fit diagram**.
Model matches appear before actions. Use the arrow keys and `Enter` to choose a result. In the browser,
`Cmd+K` or `Ctrl+K` focuses search and `Escape` returns to the previous control. In VS Code, click
the search field so the editor keeps its own keybindings.

With an engine connected, choose **Explore webshop** on an empty canvas or find it in **Search Studio**
with a model open. Choose **Play checkout** to watch the three-step checkout audit path. Close the
walkthrough to compare the sample acceptance with its reclassified finding. The read-only example
neither replaces your document nor adds an undo step.

Toolbar labels vary by release. If you see **Compare**, **Merge**, or **Notes** as separate buttons,
use those where this guide says **Review > Compare**, **Review > Merge**, or **Document > Model notes**.

## GitHub Copilot

In VS Code, open Studio in a trusted workspace with GitHub Copilot access. The extension uses
VS Code's model permission prompt. Set `tmforge.copilot.enabled` to `false` to disable the panel
and the extension's Copilot tools. The [local browser launcher](../src/ThreatModelForge.Studio/README.md#local-copilot)
provides the same panel using the GitHub Copilot SDK. The public demo and normal browser build do
not include a Copilot service.

Choose **Copilot** beside search, right-click a component, boundary or flow and choose **Ask Copilot**,
or choose **Explain** on a finding. In the local browser launcher, opening the panel checks the
GitHub account and available Copilot models. This can contact GitHub, but does not send a prompt,
diagram, chat history or attachments. Check the connected account before sending.

If signed out, choose **Sign in with GitHub**, then **Copy code** and **Open GitHub**. Enter the
one-time code only at [github.com/login/device](https://github.com/login/device). Approving signs
in GitHub CLI on this computer. Studio checks access again and opens chat automatically. **Cancel
sign-in** or closing the panel stops a pending sign-in without signing out an existing account.

For an expired code, sign in again for a new one. Use **Check again** after installing a missing
prerequisite or changing account access. If your session expires while sending, the draft and
attachments stay in the panel. Review them and choose **Send** again after reconnecting.

- **Ask** streams an explanation. For example, select a flow and ask which evidence would confirm its protection.
- **Edit** previews names, review context and catalog properties for the selection or current page. Choose **Edit entire model** for structural or document-wide changes.
- **Draft** proposes a separate page with boundaries, components and flows from your description or attached sources. It does not send the current diagram.

Edit and Draft require a connected engine and are unavailable during review or playback. **Reject**
discards a proposal. **Accept** validates it and records one undoable edit. Changed documents require
a fresh proposal. **Undo** uses the normal document history; VS Code Auto Save still applies.

### Repair a workflow

Choose **Edit** and **Edit entire model**. For example, ask: "I added a queue between Checkout and
Orders. Reroute Submit through it and repair the Delivery workflow. Keep the other paths intact."
Expand the proposed changes to compare values, then **Accept** or **Reject**. Studio rebuilds
workflow bindings against the proposed pages and checks endpoints, step order and path links.
An attached Strider ledger supplies path names, steps and links, not its evidence. Accepted path
edits switch to the embedded guide; they do not modify the external ledger file.

**Entire model** shares all pages, geometry, properties (including custom values), workflow paths,
metadata, notes, analysis settings and persisted threat decisions. In **Edit**, it allows additions,
deletions, rerouting, layout and changes to those document sections. Review risk decisions and
rule changes carefully. In **Ask**, the same scope is read-only.

### Conversation and privacy

Before sending, check **Context sent to Copilot**. The selection or current page includes IDs, names,
kinds, recognized catalog values and flow endpoint names. A finding includes its statement, severity,
rule and available mitigation. **No model data** omits these. **Attach** includes the full text of up
to five files you choose, such as source code and design notes, each up to 48 KB. Remove sensitive
material first. Studio does not search the repository or give the model tools.

The conversation follows the document across changes and selections. Studio keeps up to 20
completed exchanges (256 KiB) in the browser tab session or VS Code webview state. Reloading the
recovered workspace restores the discussion, not pending approvals or full-model permission.
Opening another browser document starts a new session. Chat is not written to the diagram;
**Clear chat** removes the current local conversation. Attachment contents and model snapshots
are not saved separately in chat, but questions and replies can quote them.

The next request can include recent questions, replies and proposal outcomes (up to 16 KiB).
Uncheck **Include previous replies** to omit them. When switching to a narrower scope, broader
history requires explicit opt-in. The current request takes priority over older replies. Requests
and replies are each limited to 64 KiB. Submitted content is subject to GitHub Copilot's data policies.

## The canvas

### Stencils

On an empty sheet, select a shape or the **Trust Boundary** label in the starter diagram to place
just that stencil. The example connections are not added to your model. You can also select **Choose
a stencil** to search the catalog, or drag a stencil to an exact position. Start with **Generic**:

| To represent... | Choose |
| --- | --- |
| A service or function that processes data | **Process** |
| A database, bucket, or queue | **Data Store** |
| A person or system outside your control | **External Entity** |
| A region with a different level of trust | **Trust Boundary** |

Search by service or role, such as `aws queue`, `gcp bucket`, or `k8s webhook`. Use the arrow keys to
choose a result, `Enter` to place it, or `Escape` to clear the search. Star a stencil for **Favorites**.
Use **Packs** to hide or restore groups; hidden packs are excluded from search but this does not disable analysis rules.

On a wide screen, **Collapse stencils** leaves a strip of favorites and generic stencils. Click or drag
an icon to place it. **Expand stencils** restores your search. Studio remembers the collapsed state.

### Boundaries and detail

Draw one trust boundary fully inside another to nest them. Partial overlaps do not create a parent.
For an explicit relationship, select the inner boundary's label and choose **Parent boundary** in the
inspector. This sets `Boundary` without moving the drawing. The outline lists children under their
parent. Dragging a boundary by its label moves its descendants and internal route points together.

Outer frames are dotted and inner or standalone frames are dashed. Studio assigns colors automatically.
Choose a **Boundary color** swatch to save a `BoundaryColor` override, or **Auto** to remove it.
Colors identify boundaries; they do not indicate risk or grant trust.

On a page with boundaries or service groups, use the controls above the diagram:

| Control | What changes |
| --- | --- |
| **Zones** | Summarizes multiple components in a boundary while keeping its child zones distinct. |
| **Services** | Combines components with the same **Service group** (`ServiceGroup`) within a single zone. A group is not a trust boundary. |
| **Components** | Restores the editable shapes, ports and routes in their authored positions. |
| **Overview** | Clears the selection and local overrides and fits the page. The starting level is Services for grouped pages and Components otherwise. |

Use the button on a boundary to change just that region. **One card** folds an outer boundary and its
descendants together. **Mixed** indicates local detail choices. Open a summary card to inspect its
members or drill down. Select a connector label to see the individual flows, directions and crossings.
A call between sibling zones crosses their individual boundaries, not their shared parent.

Following a workflow step temporarily reveals its endpoints. Switching detail does not change the
saved graph, undo history, analysis or threat references. Edit the **Service group** field on one or
more components to define groups; clear it to ungroup them.

### Architectural lenses

On a populated sheet, use **Architectural lens** beside the detail controls. The default is
**Architecture**. Switching lenses keeps your selection, zoom, and grouping. It does not edit the
model, run analysis, or add an Undo step. Walkthroughs pause lens highlights until playback closes.

| Lens | What it shows |
| --- | --- |
| **Architecture** | The normal diagram, without lens highlights. |
| **Trust** | Flows crossing one or several boundaries. A flow counts once even if it crosses several zones. |
| **Identity** | Running identity, authentication, store access controls, and flow identity or token scope. |
| **Data** | Data stores, flow classifications, and recorded caching or storage properties. |
| **Protection** | Recorded isolation, sanitization, authentication, encryption, access, signing, backup, and transport properties. |
| **Evidence** | Direct citations from a matching [workflow ledger](#reviewing-a-large-model), distinguishing assumption-only and uncited subjects. A path citation does not apply to every step. |
| **Changes** | The last successful [comparison](#comparing-model-revisions) against this canvas. Baseline-only removals appear in the list without a diagram target. |
| **Decisions** | Saved decisions and manual threats, plus generated threats when analysis is current. Model-wide entries have no diagram target. |

Select the count beside the lens to see the matching records. Select a category to filter the
diagram, or search for a value such as `OAuth` or `Customer Content`. Select the same category
again to remove that filter. A row with a diagram target takes you to the original object or flow,
even inside a group. `Escape` closes the list. Switching sheets keeps the lens but clears its filters.
Choose **Architecture** to return to the normal view.

Counts refer to the original records, not the number of visible shapes. A folded service can
include matches on its members and on flows between them. **Mixed** means its records have different
states. **Not recorded** is different from an explicit `Unknown` or an explicit `No` or `None`.
Recorded properties and citations do not verify that a control is effective.

For **Changes**, choose **Compare with baseline**, open the baseline, keep the current canvas as
the proposal, and choose **Compare**. Close the review to see the changes. Comparing two other files
does not update this lens. Editing the model or changing the effective rules makes the comparison
out of date. **N/A** means the lens has no usable source, not that there are zero matches.

### Drawing data flows

1. Hover over the source to reveal its ports. Drag from a port to a port on the destination.
2. Click a flow label or focus it and press `Enter` to select the flow. Double-click it to rename it. Set properties such as **Protocol** and **Port** in the inspector.
3. Select the flow and drag its **diamond** to bend the line in either direction. Arrow keys nudge the focused diamond by one diagram unit, or ten with `Shift`. `Escape` cancels a drag; releasing it records one undo step.
4. Use **Inspector > Line routing > Straighten** to pin a straight line, or **Reset route** to restore automatic routing (including parallel lanes). Double-clicking the diamond or pressing `Home` on it also resets the route.
5. Drag the text box to move the label. To change where its dotted leader meets the connector without moving the text, drag the **round** handle along the line.

With the round handle focused, an arrow key moves the attachment by 1%; `Shift` + arrow moves it by 10%.
`Home` and `End` choose the source and target. `Escape` cancels a drag or rename. **Inspector > Label
attachment > Reset to automatic** restores the default attachment. These layout edits do not change the connection or its analysis.

For more than one turn, double-click a segment of the selected line to add a **waypoint**. You can also use
**Inspector > Line routing > Add waypoint**; after the first point, this splits the longest segment.
Drag the square handles to route the arrow around objects. Arrow keys nudge a focused square (`Shift` for ten
units); `Delete`, `Backspace`, or a double-click removes just that corner. `Escape` cancels a drag. Each edit
is undoable. Removing the last waypoint or choosing **Reset route** returns to automatic routing.

Studio preserves the exact corners in canonical JSON and in its embedded `.tm7` layout. Microsoft Threat
Modeling Tool displays a native connector between the same endpoints, not the Studio-only polyline.

To reconnect a flow, select just that line, either on the canvas or in **Outline** if the lines overlap.
Drag the outlined ring just outside its source or destination onto another port. Other flows sharing the
original port stay attached. **Undo** restores the previous connection.

### Editing

| Action | How |
| --- | --- |
| Select several objects | `Cmd`-click (`Ctrl`-click on Windows/Linux), or hold `Shift` and drag a selection box. |
| Copy or duplicate | `Cmd/Ctrl+C`, then `Cmd/Ctrl+V`, or `Cmd/Ctrl+D`. Connections between selected nodes are included; connections to other nodes are not. |
| Delete | Press `Delete` or `Backspace`. Removing an object also removes its incident flows and their scoped threats and decisions. Undo restores them together. |
| Resize a boundary | Select it and drag a resize handle. |
| Pan, zoom, or see the whole page | Drag the canvas or use its zoom and **Fit view** controls. Select the zoom percentage to return to 100%. **Minimap** toggles the map. |
| Undo or redo | Use the toolbar buttons or `Cmd/Ctrl+Z` and `Cmd/Ctrl+Shift+Z`. |

Studio previews clear positions for overlapping flow labels on the active page (up to 512 shapes
and 1,024 flows). This does not change authored positions, anchors, ports, routes or the saved file.
Under **Tidy options**, use **Show original labels** to compare, **Preview clear labels** to restore
the preview, or **Keep preview positions** to apply the adjustments as one undoable edit.

**Tidy** fits text, separates overlaps, and routes flows on the active page in one undoable edit.
It preserves trust-boundary membership and crossings. If it refuses a change, check the named
flow or boundary, or use **Tidy options > Labels only** to keep all shapes in place. To generate
a new arrangement instead, use [`tmforge layout`](cli-reference.md#layout).

After **Tidy** or **Labels only**, save the model to keep those label positions when you reopen it in Studio.
Running Tidy again can reposition those labels; labels you dragged by hand stay where you placed them.

### Pages

Click a page tab to switch diagrams. Use **+** to add a page, double-click a tab or press `F2` to
rename it, and drag tabs to reorder them. The **×** deletes a page, its objects, and decisions scoped
to them. You cannot delete the last page.

Browser Undo keeps the last 50 edits. Visiting a page does not consume history: Undo and Redo return
to the page where the edit happened. Opening another model starts new history. Browser recovery can
restore the workspace and active page, but not the ordinary undo stack. After **Document > Clear
workspace**, you can still undo the clear after a reload if the workspace is still empty.

### Reviewing a large model

Use **Go to flow** (`F#`, beside **Search Studio**) to browse all sheets by stable flow ID. Type `F8` for exact matches,
not `F80`. Results show the sheet, connector label, and both endpoints. When a sheet-local number is also a stable ID
elsewhere, the stable match comes first. Choose the row or press `Enter` to open its sheet and highlight the arrow
and both ends. Ordinary canvas search also matches names, kinds, pages, and flow endpoints.

**Workflows** appears when you [record a workflow](#recording-a-workflow), open a model with declared paths, or
attach a matching ledger. It stays off the canvas for an unguided model. **Embedded in model** means no companion
file is needed after reopening a guided `.tm7`. Choose a named path to see its steps;
**Next** names the destination before moving. A **Continues on** link appears at the end of a path only when the author
declared it. **Related view** opens context, not another execution step. **Back** returns to the originating step.
Use **Review > Load workflow paths** to attach the matching Strider `analysis.json` (on a narrow screen, open **More commands** first).
Then open **Workflows** and choose **Download guided .tm7 copy** to keep those paths. Attachment alone is temporary;
the download does not overwrite the original. Only path names,
stable flow IDs, endpoint/sheet bindings and explicit links are embedded, not the findings or evidence text.
If the native state or a referenced step no longer matches, **Workflows** shows **Needs refresh**. Open it for the
reason and choose **Refresh workflow paths**. Navigation stays disabled until the guide matches.
Other editors may discard TMForge-specific state. A file with no declarations still supports **Go to flow**, not inferred workflows.

**Outline** appears collapsed once the current sheet has an object, boundary, or flow; it is hidden on an empty sheet.
Open it to browse the sheet's inventory or see objects grouped by boundary. This is not execution order. Select a row to
inspect the object or both ends of a flow. **Model order** follows the file; **Name order** sorts by name.
**Boundary-crossing only** filters the list without renumbering it. Use the previous/next controls or
`Alt+Up` / `Alt+Down` to step through flows. Click blank canvas to clear highlights. Press `Escape`
in the outline or workflow navigator to close it and return focus to its button.

### Component Explorer

Select one process, data store, or external entity, then choose **Explore** in the inspector. On a
narrow screen, open **Inspector** first. The component's review context and trust boundaries appear
above its connections. Select a boundary to inspect it or a connected component to explore from there.

**Reaches** follows outgoing arrows, **Reached from** follows incoming arrows, and **Both** follows
either direction. Choose one, two, three, or **All** hops. Each component appears once, at its shortest
distance on this sheet. Numbered badges show that distance on the diagram. Reachability describes
modeled data transfers, not permissions. Services and zones temporarily open to reveal the selection.

Hover or keyboard-focus a connected component to highlight the shortest connections to it, including
equally short alternatives. The footer shows both names and the hop count without zooming or moving
the diagram. Leaving the row restores the full neighborhood. This preview is not a declared workflow.

**Flows** lists individual incoming and outgoing arrows, including parallel connections and the
boundaries each crosses. Select a row to inspect the flow or its play button to preview it.
**Workflows** lists only declared paths that use those arrows. Play a path from the start or choose
a numbered step, including repeated visits. Neither list changes when you change the hop limit.

Saved threat decisions are available before analysis. **Analyze model** runs the existing checks and
shows related threats, mitigations, and other findings for the component and its direct flows. When
results are out of date, re-run analysis to refresh them. **Evidence** lists available citations from
a matching attached ledger; they are not saved with the diagram.

Choose **Properties** to resume editing. Exploring does not modify the model or add undo steps.

### Recording a workflow

On a sheet with arrows, choose **Review > Record workflow** (under **More commands** on narrow
screens). To start with a particular arrow, select it and choose **Start workflow here** in the
inspector. You can also use **New workflow** in an open **Workflows** panel.

1. Give the workflow a unique name. Select an arrow, its label, or a flow in the list to add a step.
2. Follow the dashed arrows. Each next flow starts at the previous receiver on the same sheet.
    Numbers show the order you chose, including repeated visits. **Undo step** and **Redo step**
    change the draft. To replace the rest of a path, select a step and choose **End at step**.
3. To annotate a step, open **Flow note**. This edits the arrow's **Review context**, shared by
    every occurrence in every workflow. The note is included in interactive HTML even when model
    notes are excluded.
4. Choose **Preview** to play the draft. Close playback to resume editing. **Cancel** discards
    the draft, including note changes.
5. **Save workflow** applies the path and its notes as one undoable model edit and opens
    **Workflows**. Use the document's **Save** command to keep the guide in TM7 or TMForge JSON.
    An [interactive HTML export](#sharing-an-interactive-model-offline) can play the paths offline
    but cannot edit them.

To explore an alternative, select a numbered step in **Workflows** and choose **Branch from step**.
The new path starts with the steps through that point. By default the original links to it as a
**Related view**. Under **Linked workflows**, choose **Continues on** for an explicit handoff to
another path, including one on a different sheet. **Edit workflow** lets you change the sequence,
rename the path, or delete it. Deleting a path removes its incoming links, not the diagram arrows.

Recording needs no ledger. If one is attached, saving requires confirmation to replace the embedded
paths with the edited copy and detach the ledger. The ledger file stays unchanged, and its evidence
is not copied into the model.

### Playing a walkthrough

Open **Workflows**, choose a declared path and select **Play workflow**. For a diagram without a
workflow, select a single arrow and choose **Play flow** in the inspector. Studio does not infer
an execution order from the drawing.

The marker follows the arrow from sender to receiver, including replies on a shared connector.
The player shows the original flow name, endpoints, crossed boundaries and any **Review context**.
Groups containing participants open for the duration of the walkthrough, so steps do not rearrange
the diagram. **Focus path** hides unrelated objects and flows but retains enclosing boundaries.
**Follow active step** frames just the current handoff.

Pause and resume in place, choose a speed from 0.5x to 2x, or drag the step slider to pause at a
specific step. With a player button focused, use `Left` or `Right` to step, `Home` or `End` to jump,
and `Escape` to close. Playback stops at the final step. Choose **Replay walkthrough** or close the
player to choose a linked continuation. Switching tabs pauses playback. With reduced motion enabled,
steps advance with static highlights instead of a moving marker or animated camera.

Playback is temporary. It does not edit the graph or add undo history. Changing the model, sheet
or guide stops the current walkthrough.

### The inspector

Select an object or flow to edit its properties. **Pin inspector** keeps the panel open without a
selection. An imported **(unrecognized)** value stays unchanged until you replace or clear it.
Use `Unknown` if you lack evidence for a control. `No` and `None` mean you checked and it is absent.
[How rules treat unknown values](analysis-rules.md#unknown-and-the-three-states-of-a-control).

#### Review context

Select a component, boundary, or arrow and enter **Review context**. Explain the responsibility a component owns, what a transfer enables its receiver to do, or which trust assumption changes at a boundary. Keep the diagram label short. The note stays with that object in native TM7 and canonical JSON. HTML model reports show it under the object's diagram, and Markdown model reports include it beside the object or flow. Clearing the field removes it.

For example, on **Orders API → Audit Log**, an author might write: “Observed: the API emits an order-change event. Intent: support can reconstruct a change after the order is edited again. Unknown: whether checkout waits for the audit write.” Cite the source for an observation. An explanation is not proof of a control or a risk acceptance.

#### Editing several objects at once

Select objects of the same kind or select only flows. The inspector applies a property change to the
whole selection in one Undo step. **(mixed)** means values differ; **(none)** removes that property
from every selected object. Mixed kinds can be deleted together but cannot be edited together.

#### Model notes

Choose **Document > Model notes** to add a model-wide note and optional author. Choose **Selection**
to return to the selected object's properties. Notes travel with native TM7, canonical JSON, share
links, and HTML model reports. They do not change findings or record risk acceptance.

## Validating against the engine

Open **Analysis Rules** (**Rules** on smaller screens) to choose checks before the first run, or choose **Analyze** to check all
pages and open **Results**. Both tabs share the space normally used by the stencil palette. Switch
between **Rules** and **Results** with the tabs or the left and right arrow keys while a tab has
focus. Each list keeps its search, filters and scroll position. Switching tabs also keeps open rule
help and unfinished threat edits.

In **Rules**, the summary counts all enabled and disabled rules, including rules disabled by a
pack. Search by rule ID, description or pack and combine **Status** and **Severity** to narrow the
list. The match count reflects the filters, while the summary and pack counts cover the full
catalog. Search temporarily opens matching packs. Clear the search to restore their previous
expansion state, or choose **Reset filters** to clear the search and both filters.

Select a pack name to expand or collapse it. Use its checkbox to turn the pack on or off without
losing individual rule choices. Each rule or pack toggle has its own **Undo** and **Redo** step.
If a toggle removes the focused row from a filtered list, focus moves to the next available
checkbox, the previous one at the end of the list, or search if none remain.

Choose **?** for the full check and available remediation. **Disabled** means the check is off.
**Not evaluated** means there is no current analysis for the model. After the first run, changing
rules refreshes the results in the background. Enabled checks show **Updating** during a run.
Only a current analysis of an enabled check can show **No findings**.

In **Results**, search by subject, rule, ID or evidence. Select a row to frame its subject and use
**Properties** to inspect it. For a flow, both endpoints are highlighted. **Details** retains the
full statement and IDs even when the row shows a shorter condition and next action.

Select a result's rule ID to open its settings. Select a rule's finding count to see just the
results from that rule, including generated threats. These views temporarily bypass list filters.
**Back to rules** or **Back to results** retraces one link at a time, restoring the originating
row, filters and scroll position. Manual threats have no rule link.

On tablets, the queue and inspector take turns beside the diagram. On phones, switch between
**Rules**, **Results**, **Diagram** and **Properties**. Choose **Results** or press `Escape` in the inspector to
return to the selected row with the same filters. **Exit review** brings back the workspace and your
minimap preference. Model-wide and unresolved findings do not invent a selection.

Open **Analysis Results** (**Results** on smaller screens) above the diagram to revisit the last run without analyzing again.
If the model has changed since the last run, choose **Re-run analysis**. The previous results stay
available until a new run succeeds. When the engine is unavailable, you can still draw and save the
current JSON workspace, but offline authoring does not check the model for security findings.

### Custom rule packs

In **Analysis Rules**, turn rules or packs on or off. With the local engine, choose **Load rule pack...**
to add a `.tmrules.json` file. Studio records its ID and fingerprint in the model, not the pack itself.
An invalid replacement leaves the previous pack in use. A missing or changed expected pack produces
an error finding; **Use built-in rules** clears the custom pack and its pin. With a hosted API, ask the
operator to [configure the pack on the server](api-reference.md#custom-rule-packs).

## Authoring & editing threats

Filter the register by **Page**, **State**, and **Severity**. A state filter shows threats only;
**Unrated (manual)** finds author-created threats, which have a priority but no rule severity.
**Details** shows the full statement, IDs, references, and recorded rationale.

- Choose **Edit** to change a threat's title, state, priority, description, or mitigation. **Accepted** exposes a justification field. Clear a rule threat's title to restore the rule's wording; its category is read-only.
- Choose **+ Add threat** for a risk the rules don't cover. Give it a title, choose a category, and select an object, a flow, or model-wide scope. You can delete manual threats.
- **Apply changes** updates the model; **Cancel** discards the form edit. Neither writes the file. Closing Results preserves an unfinished edit.

**Save**, **Share model**, and exports of interactive models, assessments, diagrams, and findings
apply a valid pending threat edit before producing output. If it is incomplete, Studio reopens
Results and focuses the field to correct. No file or link is produced. Before exporting through
**Model formats**, choose **Apply changes** yourself. Sharing and exporting do not mark the file
saved. Accepting a threat records a decision; it does not make the underlying finding go away.

## Sharing an interactive model offline

Choose **Export > Interactive threat model** in browser Studio or VS Code. On a narrow screen,
open **More commands** first. Review the contents, then choose **Download HTML**. Send the single
`.interactive.html` file. The recipient opens it in a browser with JavaScript enabled, without a
server, extension, or companion files. The file is a read-only snapshot, not an editable backup.

The viewer opens on the exported sheet. Use **Outline** or search to find an object or flow,
switch detail levels, or select a component to explore connections. **Workflows** plays declared
paths from the embedded guide or a matching attached ledger. Studio warns and omits mismatched
paths. Individual flows can still be played. **Threats** opens the register; select a result to
highlight its scope, or expand **Details** to read its mitigation and decision. **Model** lists
the sheets, metadata, and any included notes.

The viewer opens in **Architecture**. It supports the [architectural lenses](#architectural-lenses)
except **Changes**: no baseline is exported. **Evidence** requires the author to include citations.

**Analysis:** Include current results or run the configured engine at export time. With analysis
off or no engine available, the viewer shows saved threat decisions only. It does not run rules
when opened or update after the original model changes.

**Notes and citations:** Model notes (including authors) and attached ledger citations (including
source locations) are separate opt-ins. The original ledger, native file, and Copilot session are
not embedded.

**Privacy:** Anyone with the HTML can read all exported sheets, properties, review context,
metadata, and saved threat decisions. The file is not encrypted. Review it before distribution.
External catalog references are links and require a connection if followed.

For a document to print or save as PDF from the browser, choose **Export > Printable assessment**.

## Downloading reports

Open **Export** (under **More commands** on narrow screens). **Analysis findings** and
**Model formats** open in the same menu. Use the back arrow, `Left`, or `Escape` to go up a level.

| Under **Export**, choose... | To download... |
| --- | --- |
| **Interactive threat model** | A [read-only HTML viewer](#sharing-an-interactive-model-offline) for exploring the model offline. |
| **Printable assessment** | A print-friendly HTML document with an executive summary, threats, mitigations, and a diagram per page. |
| **Diagram only** | An SVG of the diagrams, without analysis. |
| **Analysis findings > Findings report** | Analysis findings as readable HTML. |
| **Analysis findings > Code scanning** | SARIF for code scanning and CI. |
| **Analysis findings > Machine-readable** | JSON for automation. |

## Importing and exporting

**Open File** accepts native TM7, canonical JSON, and the [supported interchange formats](formats.md).
Review preflight warnings before continuing. Errors block the import; canceling leaves the current
workspace unchanged. If you have unsaved edits, choose **Save**, **Discard**, or **Cancel** before replacement.

- **Save** writes to the opened file in its format when the browser has writable access. Without it, choose a destination or download a copy. After recovery, select the destination again. A recovered draft is not a saved file.
- **Export > Model formats** creates a separate copy in a format the current engine can write. It does not change where Save writes. Review conversion warnings. A JSON or diagram export does not contain the original TM7 template and full native register.
- **Native TM7:** Save preserves unrelated XML, the template, and unaffected threat decisions. An unchanged valid file with an existing template retains its bytes; edited XML may be reformatted. Line trust boundaries are retained but are not drawn or analyzed on the canvas. Deleting their page also deletes them.
- **Recovery storage:** save before reloading if Studio warns that storage is full. If the bound file changed on disk, Studio refuses to overwrite it. In a download-only browser, verify the downloaded copy before discarding the workspace.

### Preflight review

If the **only** TM7 errors are unattached or cross-page endpoints, choose **Review recovery import**
to see which flows and scoped threats would be omitted. **Import recovery copy** opens a separate,
unsaved `.recovered.tmforge.json` file; it does not repair or overwrite the original. Review losses
before relying on the copy's analysis. Malformed files, ambiguous IDs, and input limits still block
import. See [preflight diagnostics](formats.md#preflight-and-import-diagnostics).

### Opening an authoring manifest

Use **Open File** on a manifest declaring `"schema": "tmforge-manifest"`. Studio builds the diagram;
**Save** offers a new `.tmforge.json` file and does not overwrite the manifest. For a legacy manifest
without the declaration, use [`tmforge apply`](cli-reference.md#apply).

### Opening Threat Dragon v2 JSON

Imported threats appear as manual entries after **Analyze**. **Save** writes the supported subset
back to the opened file; **Export > Model formats > OWASP Threat Dragon** creates a copy. Keep the original if styling, routing, or
thumbnails matter. Unsupported changes can block a save. See [Threat Dragon import and export](formats.md#threat-dragon-owasp-threat-dragon-v2).

### Opening Mermaid or DOT

Open a supported flowchart (`.mmd`, `.mermaid`) or directed graph (`.dot`, `.gv`). Review inferred
object types and boundaries; an edge label such as `HTTPS` does not set a security property. Save
as a new `.tmforge.json` file. Studio does not write Mermaid or DOT. [Supported syntax](formats.md#mermaid-and-dot-starter-model-import).

## Comparing model revisions

Choose **Review > Compare**, select a **baseline** file, and compare it with the current canvas or a
**proposed** file. Select a change to see its objects on both diagrams. Filter by structure, boundary
crossings, findings or decisions. Closing the review leaves both documents unchanged.

**Decisions** shows before and after values for authored threat fields and model notes, matched by
ID, not title. Revising only a justification is a decision change. Accepting a generated threat can
also reclassify its finding; **View finding** and **View decision** link those two views of one risk.
Both revisions use the current rules and each model's selections. **N/A** means the comparison is
unavailable, not that nothing changed. Metadata differences are warnings. See
[comparison coverage and limits](api-reference.md#model-comparison).

## Sharing a model as a URL

In browser Studio, choose **Document > Share model**, then **Copy link**. **Anyone with the link can
read the entire snapshot**, including notes, properties, and recorded decisions. The URL fragment is
not uploaded to the static host; it is not encryption or access control. Share only with intended recipients.

The recipient needs access to the Studio instance in the URL; a localhost link does not publish
your instance. Opening the link requires a local browser engine and confirmation before replacing
the workspace. The snapshot opens as a new, unsaved JSON model. Native source, generated results,
custom rule-pack code, and undo history are not included. Send any required rule packs separately.

If the link exceeds 16 KiB, the uncompressed model exceeds 1 MiB, or compression is unavailable,
use **Download model** instead. VS Code does not offer URL sharing.

## Merging edits from two branches

1. Choose **Review > Merge**. Select **Ours** and **Theirs**. Supply **Base** (the common ancestor) for a three-way merge. Without it, differences between shared objects require a two-way resolution.
2. Choose **Ours** or **Theirs** for each conflicting property. Check structural conflicts such as deleted objects or dangling flows; these keep your version for manual review.
3. Choose **Load into editor** to open an unsaved `merged.tmforge.json` draft, or **Download .tm7** to write a separate native file. Matching uses stable IDs, not names. For Git integration, see [`tmforge merge`](cli-reference.md#merge).

## Local development

For hot reload, see [running Studio from source](../src/ThreatModelForge.Studio/README.md#run).

### Regenerating the API client

See the [Studio contributor instructions](../src/ThreatModelForge.Studio/README.md#regenerate-the-api-client).
