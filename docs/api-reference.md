# Engine API reference

Use the `/v1` API to read a model, run analysis, convert formats, or download a report.
Requests supply the model or file content; the server does not store it. For request and response
types, see the [OpenAPI document](../src/ThreatModelForge.Api/openapi/v1.json) or `/openapi/v1.json` on your host.

**The API has no built-in authentication or authorization.** Bind it to loopback for local use.
Follow the [deployment security guidance](deployment.md#security-posture) before sharing it.

## Run

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/hacks4snacks/tmforge
```

Open `http://localhost:8080/` for Studio. To try the API, run this from the repository root in
another terminal. The response includes `findings`, `threats`, `rulePacks`, and `diagnostics`.

```bash
curl -fsS http://localhost:8080/v1/model/analysis \
  -H 'Content-Type: application/json' --data-binary @examples/rule-packs/starter-model.tmforge.json
```

## Endpoints

| Method & path | Tag | Purpose |
| --- | --- | --- |
| `GET /v1/health` | System | Liveness probe. |
| `GET /v1/formats` | Formats | List supported formats and their capabilities. |
| `POST /v1/detect` | Formats | Detect a file's format from its bytes. |
| `GET /v1/stencils` | Catalog | List element stencils. |
| `GET /v1/stencil-packs` | Catalog | List stencil packs. |
| `GET /v1/rules` | Catalog | List analysis rules. |
| `GET /v1/rule-packs` | Catalog | List rule packs. |
| `GET /v1/rule-bundle` | Catalog | Report which custom rule packs this host loaded, and any load diagnostics. |
| `GET /v1/property-schema` | Catalog | List the typed custom-property schema the rules read. |
| `POST /v1/model/analyze` | Model | Analyze a model and return findings. |
| `POST /v1/model/analysis` | Model | One analysis action: findings **and** threats from a single rule evaluation, plus the effective rule packs and diagnostics. |
| `POST /v1/model/analysis-document` | Model | Record the analysis as a versioned, reconcilable `tmforge-analysis` document. |
| `POST /v1/model/threats` | Model | Generate the STRIDE threat register (rule threats plus the model's author overlay). |
| `POST /v1/model/threat-register` | Model | Split the register by origin and standing: manual, current-generated, stale-generated, and entries whose rule was not part of the run. |
| `POST /v1/model/merge` | Model | Merge base/ours/theirs canonical models and return the merged model plus conflicts. |
| `POST /v1/model/read` | Model | Parse uploaded bytes (base64) into the canonical model. |
| `POST /v1/model/preflight?to=<format>` | Model | Check source bytes and optionally preview conversion losses without writing or analyzing. |
| `POST /v1/model/recover/tm7` | Model | Explicitly create a canonical recovery copy without unresolved flows and their scoped threats. |
| `POST /v1/model/manifest` | Model | Materialize a declarative authoring manifest into a model (the `tmforge apply` build). |
| `POST /v1/model/compare` | Model | Read-only structure, boundary crossings, findings and optionally author-owned decision changes. |
| `POST /v1/model/layout` | Model | Return geometry-only updates after preserving every boundary membership and actual flow crossing; unsafe candidates are refused atomically. |
| `POST /v1/model/convert?to=<format>` | Model | Convert a model to another format. |
| `POST /v1/model/export/tm7` | Model | Export a model as a `.tm7` file. |
| `POST /v1/model/save/tm7` | Model | Apply canvas edits to original TM7 bytes without reconstructing the native document. |
| `POST /v1/model/report?format=<html\|svg>` | Report | Render a model to an HTML or SVG report. |
| `POST /v1/model/analysis-report?format=<sarif\|html\|json>` | Report | Render the analysis findings as SARIF, HTML, or JSON. |
| `GET /openapi/v1.json` | n/a | The OpenAPI document. |

Writable format ids are `tm7`, `tmforge-json`, `drawio`, `vsdx`, and the bounded `threat-dragon` subset.
Threat Dragon conversion returns `application/json` with a `.threatdragon.json` filename and rejects
unsupported fields with a problem response. Read/preflight additionally accept the import-only
`mermaid` and `dot` formats. Query `/v1/formats` for each format's
read/write capabilities rather than assuming every registered reader is an export target. See
[Formats & interoperability](formats.md).

## Errors

Handled input exceptions and API fallback errors use
[RFC 9457 problem documents](https://www.rfc-editor.org/rfc/rfc9457) (`application/problem+json`).
The common application statuses are:

| Status | Meaning | Examples |
| --- | --- | --- |
| `400` | The request was unusable as sent. Retrying it unchanged cannot help. | Body that is not JSON; a missing `?to=`; an unregistered format id; content that is not valid base64; uploaded bytes that are not the format they claim to be. |
| `404` | The path is not part of the `/v1` API, or the content was not recognized. | A mistyped endpoint; `POST /v1/detect` on bytes matching no known format. |
| `500` | The server failed to process the request. | Unexpected engine or host failure. |

The host or proxy can also return `413` for an oversized body or `415` for an unsupported content type.
Those responses may have a different shape.

The `detail` of a `400` names what was unusable, so the request can be corrected without guesswork:

```json
{
  "status": 400,
  "title": "The request could not be processed as sent.",
  "detail": "No threat model format with id 'nonsense'.",
  "instance": "/v1/model/convert"
}
```

## Document preflight

Send the same `{ "contentBase64": "...", "formatId": "tmforge-json" }` payload used by the read
endpoint to `POST /v1/model/preflight`. `formatId` is optional; it can also be `tmforge-manifest` for
explicitly selected legacy manifests. The optional `to` query parameter selects a writable conversion
target. No rule evaluation, file write, or remote content resolution occurs.

The response is `{success,canRecover,format,targetFormat,diagnostics}`. Each diagnostic contains a stable
`code`, `severity` (`error`, `warning`, `info`), source `path`, and actionable `message`. JSON
diagnostics use JSONPath locations; foreign-reader failures may include a provider-specific location
in their message. An assessment that finds input errors still returns HTTP **200** with
`success: false`. Invalid request JSON or base64 remains an ordinary **400** problem response.

Read `success` and `diagnostics` before converting. Warnings describe possible data loss, not
security findings. Limits are 8 MiB of decoded input, 64 levels of JSON nesting, and 100 diagnostics.
An exhausted diagnostic budget is an error. Fix the reported problems and retry.

### Explicit TM7 recovery

`canRecover: true` means the source is TM7, all blocking errors are unresolved flow endpoints, and
the target is omitted or `tmforge-json`. `success` remains **false**: normal import or conversion
is still blocked. Clients must present the diagnostics and obtain explicit recovery consent.

After consent, send `{ "contentBase64": "..." }` to `POST /v1/model/recover/tm7`, or call WASM
`RecoverTm7(contentBase64)`. Both return a validated `TmForgeModelDto` for a **separate canonical
copy**. Broken flows and threats scoped to them are omitted, never reconnected heuristically.
Unrelated pages, objects, identities and supported authored threat edits are retained. Native-only
data remains in the original source and is subject to the canonical conversion warnings.

The operation rechecks the original bytes and refuses other failures, including malformed XML,
identity collisions, input limits and truncated diagnostics, with HTTP **400**. It writes no files
and does not change validation policy. Clients must not bind the returned copy to the source's
save destination or describe analysis of the reduced copy as analysis of the complete source.

## Native TM7 saving

`POST /v1/model/save/tm7` accepts `{ "contentBase64": "...", "model": { ... } }`: the original
native bytes and the edited `tmforge-json` projection returned by `/v1/model/read`. The response is
`application/xml` with a `model.tm7` download name. No server-side file or session is created.
Clients that keep the opening bytes as an undo baseline may also send `previousContentBase64`, the
latest successful save. This retains newly materialized decisions and definitions across successive
saves. Undo must retain the pre-deletion native snapshot as well as the canvas and decisions; use
that snapshot as `contentBase64` when restoring deleted data. Clients that instead advance their
source to the last saved document can omit `previousContentBase64`.

An unchanged valid model with a template returns the original bytes. Edited saves preserve unrelated
native XML, templates, and decisions, but can change formatting. Deleting an object, flow, or page
removes threats and decisions scoped to it. Renames, moves, and disabled rules do not delete decisions.

Model-wide notes use the canonical `notes` array with native `id`, `message`, `date`, and `addedBy`
fields. A supplied array replaces the notes collection; `notes: []` explicitly clears it. Omitting
`notes` or supplying `null` leaves native notes unchanged for compatibility with older clients.
Note edits preserve unrelated XML and retain unrecognized fields on surviving notes by native ID.
Recorded dates and authors are caller-owned; changing text does not refresh them automatically.

New generated threats require the expected rule packs; missing packs do not block unrelated diagram
edits. Connector ports, label offsets and attachments, canvas positions, and analysis selections
are stored in a Studio XML extension. Other editors may discard it.

Malformed sources and edits that cannot be preserved safely return **400** with a reason, not a
lossy fallback. The native source and output are limited to 8 MiB; XML DTDs are prohibited and XML
depth is limited to 128. Existing JSON limits also apply to the edited projection. The caller must
check for external file changes before replacing its local file.

The WASM `SaveTm7(contentBase64, tmforgeJson)` export calls the same engine method and returns
base64 bytes. `SaveTm7WithPrevious(contentBase64, tmforgeJson, previousBase64)` supports the retained
undo-baseline workflow. `/v1/model/convert` and `/v1/model/export/tm7` create new native documents with the active
template and Studio presentation state; they cannot recover foreign data absent from their input.

## One analysis action

Use `POST /v1/model/analysis` when you need both findings and threats. Send canonical model JSON:

```bash
curl -s -X POST http://localhost:8080/v1/model/analysis \
  -H 'Content-Type: application/json' --data @model.tmforge.json
# { "findings": [...], "threats": [...], "rulePacks": [...], "diagnostics": [] }
```

Use `/v1/model/analyze` for findings only, or `/v1/model/threats` for the register only.

## Model comparison

`POST /v1/model/compare` accepts `{ "baseline": <tmforge-json>, "proposed": <tmforge-json> }`.
Both snapshots are required. It returns `ModelCompareResultDto`:

```json
{
  "success": true,
  "findingsAvailable": true,
  "unchangedFindings": 12,
  "changes": [],
  "warnings": [],
  "diagnostics": []
}
```

`success` describes the **structural comparison**, not analysis availability. Invalid topology,
ambiguous ids, or exceeded comparison limits return HTTP **200** with `success: false`, diagnostics,
and no partial changes. Malformed request JSON still receives a **400** problem response.

Each change has a stable `id`, a `section` (`structure`, `crossings`, or `findings`), a `kind`,
`title`, and `properties: [{key,from,to}]`. Structural/crossing kinds are `added`, `removed`, or
`modified`; finding kinds are `introduced`, `resolved`, or `reclassified`. Optional `elementKind`,
`ruleId`, and `severity` describe the target. `baselineElementIds`/`proposedElementIds` and the
side-specific page ids/names preserve the caller's ids for navigation; an absent side has no target.
Flow highlights include endpoints, and crossing highlights include changed boundaries.

Objects match by ID, not name. Page moves and changed trust-boundary crossings are included;
purely visual moves are not. Both snapshots are analyzed with the host's current rules and their
own disabled selections. Accepting a threat reclassifies its finding; it does not resolve it.

A missing expected pack, load diagnostic, or analysis failure sets `findingsAvailable: false` and
returns **no findings changes**, while structural changes can remain available. Different source-id
representations of a shared object/page, such as aliases versus exported GUIDs, also disable findings
comparison instead of manufacturing resolutions. Different effective rule selections warn because
the resulting delta can reflect rule configuration rather than a changed security condition.

Add `"includeDecisions": true` beside `baseline` and `proposed` to request the `decisions` section.
The default request keeps the original three sections and warns when notes or threat records differ.
Check `decisionsAvailable` before interpreting zero rows: only `true` confirms coverage. Older engines
can omit it. Decision comparison is independent of `findingsAvailable`; duplicate or missing record
identities fail comparison rather than guessing at a pairing.

Each `decision:note:<id>` or `decision:threat:<id>` row is `added`, `removed` or `modified`. `properties`
contains only changed values: note message, author and date, or threat state, justification, priority,
mitigation, title, description, category and scope. `from` or `to` can be null for an absent value.
Use `threatId` to join a decision with its corresponding finding change. An acceptance is not a second
risk. Unedited generated prose is not compared as an author decision. Model metadata is warning-only.

Preflight foreign source bytes with `to=tmforge-json` before reading them, and retain
those import-loss diagnostics with the review. The endpoint receives canonical snapshots, so it cannot
recover or diagnose information already omitted by an earlier conversion.

Limits per snapshot: 8 MiB of serialized canonical JSON, 32 pages, 1,024 elements, 2,048 flows, and
1,000,000 flow/boundary pairs. The total change limit is 10,000, with refusal rather than truncation.
No input model, file, rule selection, or stored triage is modified.

## Shared arrangement

`POST /v1/model/layout` accepts a `LayoutRequestDto`: `model` is the **original** canonical model;
optional `page` selects a name or one-based index (otherwise every page); and optional `options`
supplies layout metrics such as
`nodeSpacing`, `layerSpacing`, `maxWidth`, and `boundaryHeaderHeight`.

Without `positions`, the engine generates a bounded arrangement, as used by the CLI's explicit
layout command. `maxWidth` defaults to `1760` for its MTMT-oriented layout.

For in-place cleanup, supply `positions: [{id,x,y,width,height}, ...]` for every element on the
selected pages. The engine validates those exact rectangles against the original
model's memberships and crossings, recomputing connector endpoints but never re-layering the
candidate. Partial, duplicate, unknown or out-of-bounds positions are refused.
Use the original geometry as the baseline; include any text-fit resizing in `positions`.
Invalid topology, unsafe boundary changes, or excessive work cause refusal. Layout does not run analysis.

The response is `{success,error,elements,pages,components,labelOverlaps}`. On success, `elements`
contains only `{id,x,y,width,height}` keyed by the original author ids. Apply those rectangles to the
existing document; do not replace it. Pages, topology, properties, rule selections, triage and view
state remain owned by the caller. A refusal returns HTTP `200` with `success: false`, a reason, and
an empty `elements` array; malformed request JSON still receives the ordinary `400` problem response.

All requested pages succeed or none do. Element width and height must each be at least 20 units.
See [layout limits](cli-reference.md#layout) for the other bounds.

## Custom rule packs

Custom rule packs are deployment configuration, not request input: this host never loads new rule
packs from a request body. Requests can still carry model properties and analysis selections that
affect which configured rules run. Name the packs (files or directories) with
the `TmForge:Rules` setting and they are read once at startup, then applied to every rule-reading
endpoint — catalogs, analysis, threats, reports, and `.tm7` export — as one effective bundle:

```bash
# a single pack, or a ';'-separated list; set the listener explicitly
TmForge__Rules='/etc/tmforge/corporate.tmrules.json' \
  dotnet ThreatModelForge.Api.dll --urls http://localhost:8080
```

Confirm what actually loaded before trusting a clean run:

```bash
curl http://localhost:8080/v1/rule-bundle
# { "rulePacks": [ { "id": "corporate", "version": "2.1", "fingerprint": "sha256:...", "ruleCount": 12 } ],
#   "diagnostics": [] }
```

A model may pin the packs it was reviewed with; a missing or changed pack becomes an `error` finding
with rule id `rule-pack-mismatch`. See
[Custom rules on every surface](analysis-rules.md#custom-rules-on-every-surface).

## Usage examples

### Liveness

```bash
curl http://localhost:8080/v1/health
```

### Discover capabilities

```bash
curl http://localhost:8080/v1/formats          # what can be read/written and how faithfully
curl http://localhost:8080/v1/rules            # the analysis rules
curl http://localhost:8080/v1/rule-packs       # the rule packs (core-hygiene, stride-completeness, ...)
curl http://localhost:8080/v1/property-schema  # typed custom properties the rules read
curl http://localhost:8080/v1/stencils         # authoring stencils
```

### Detect a format

`POST /v1/detect` takes a JSON object with `contentBase64`, not a multipart file. This example uses
`jq` and the checked-in webshop model; the response identifies the format as `tm7`.

```bash
base64 < examples/webshop.tm7 | tr -d '\r\n' | jq -Rs '{contentBase64: .}' | \
  curl -fsS http://localhost:8080/v1/detect -H 'Content-Type: application/json' --data-binary @-
```

### Analyze a model

`POST /v1/model/analyze` returns findings for a supplied model, the same rule engine `tmforge analyze`
uses. Studio uses the combined `/v1/model/analysis` operation for findings, threats, and recorded
analysis from one evaluation; its WASM transport exposes the same engine operation locally.

Each finding's `id` is stable: `{ruleId}:{diagram}:{target}:{occurrence}`, where the diagram and
target segments are the element ids from the request model (they read `model` when the finding is
about the model or a whole diagram). The same model analyzed twice produces the same ids, and
enabling or disabling an unrelated rule leaves the other ids alone — so a caller can reconcile a
finding against a previous run. See
[finding identity](analysis-rules.md#finding-identity) for the details and the one caveat.

### Record the analysis

`POST /v1/model/analysis-document` returns a versioned `tmforge-analysis` document — the analysis as
**evidence** rather than as something to render:

```jsonc
{
  "schema": "tmforge-analysis",
  "version": 1,
  "model":    { "name": "Payments", "fingerprint": "sha256:b5c79b9a..." },
  "analyzer": { "name": "ThreatModelForge.Analysis", "version": "0.7.0.0", "fingerprint": "sha256:6f6d4de7..." },
  "rulePacks": [],
  "findings": [
    {
      "id": "TM1013:7e3f1d52...:f1:0",
      "ruleId": "TM1013",
      "severity": "warning",
      "message": "...",
      "diagram": "7e3f1d52...",
      "elementIds": ["f1"],
      "disposition": "generated-threat",
      "threatId": "80f5b13b...:TM1013"
    }
  ],
  "diagnostics": []
}
```

Every finding carries exactly one **disposition**:

| Disposition | Meaning |
| --- | --- |
| `generated-threat` | Threat-bearing and not yet triaged. |
| `unresolved` | Threat-bearing and explicitly marked as needing investigation. |
| `accepted` | Threat-bearing and accepted as a risk. |
| `mitigated` | Threat-bearing and mitigated. |
| `hygiene` | The rule declares no threat category, so this is a modelling-quality observation, not a risk. |
| `suppressed` | A suppression silenced it; it is recorded rather than dropped. |

The four threat-bearing dispositions have a `threatId` for lookup in `/v1/model/threats`;
`hygiene` and `suppressed` do not. Use the structural model fingerprint and analyzer fingerprint
to compare runs. The document omits timestamps; record the run time in your pipeline if needed.

### Generate threats

`POST /v1/model/threats` returns the model's **STRIDE threat register** the same rule findings as
`analyze`, framed as threats and overlaid with the model's author-owned state. The request model's
`threats` overlay carries risk acceptance, per-threat edits (state, priority, mitigation, description),
and **manually-authored threats** (`manual: true`, keyed in the reserved `manual:` namespace, scoped to
element ids or model-wide). Those edits and manual threats round-trip into the exported `.tm7` register,
so a threat accepted or authored in Studio opens in the Microsoft Threat Modeling Tool. This powers
Studio's threat panel and the `tmforge threats` verb.

A manual entry whose `id` is not a usable identity — malformed, or already claimed by another threat —
is reported in `diagnostics` rather than silently dropped, and the first entry to claim an id keeps it.

### Split the threat register

`POST /v1/model/threat-register` classifies every register entry against one analysis run and returns
the counts plus a per-entry `state`:

| State | Meaning |
| --- | --- |
| `manual` | An author wrote it. Rules never produce or retire it. |
| `current-generated` | The current rules still produce it. |
| `stale-generated` | Stored, but the rule ran and no longer produces it. |
| `indeterminate-generated` | Its rule was not part of this run, so its standing cannot be judged. |

Applying a generation result never deletes, so triage survives every re-run — which is exactly why a
left-over entry needs to be distinguishable from a live one. Staleness is only ever claimed when the
rule actually ran; an entry whose rule is missing or disabled is counted in `indeterminateGenerated`
and its rule named in `unavailableRuleIds`, never assumed stale.

The counts are **not a partition and must not be summed**. What "stored" means also depends on the
format: a `.tm7` carries the full generated register, while canonical tmforge-json persists only
author-owned state — so on this endpoint `staleGenerated` is most useful as *triage that no longer
matches any threat the rules produce*.

### Convert / export

```bash
curl -fsS 'http://localhost:8080/v1/model/convert?to=drawio' -H 'Content-Type: application/json' \
  --data-binary @examples/rule-packs/starter-model.tmforge.json -o starter.drawio
```

To create a native copy, send the same model to `/v1/model/export/tm7` or `/v1/model/convert?to=tm7`.
To preserve an existing native document, use [native TM7 saving](#native-tm7-saving) instead.

### Report

`POST /v1/model/report?format=html` (or `format=svg`) renders a report from a model, the hosted
equivalent of `tmforge report`. Multi-page models render every diagram: the HTML report has one
section per page, and the SVG stacks the pages. HTML reports generate the enabled rule-backed threats
on demand, overlay the model's manual threats and triage, and show rule id, STRIDE category, scope,
priority, mitigation, references, and decision note. SVG output renders diagrams only.

`POST /v1/model/analysis-report?format=sarif` (or `html` / `json`) renders the *analysis* artifacts
instead — the findings evidence, not the threat-model document. These are the same artifacts
`tmforge analyze --reportFolder` writes, so a report served here and a file written in CI are the
same document. An unrecognized format falls back to the readable findings HTML.

```bash
curl -s -X POST 'http://localhost:8080/v1/model/analysis-report?format=sarif' \
  -H 'Content-Type: application/json' --data @model.tmforge.json -o findings.sarif
```

Threat-model HTML and analysis reports use the host's configured rule packs and honor the model's
disabled selection. SVG is diagram-only and does not evaluate rules.

## OpenAPI & client generation

Use `/openapi/v1.json` from the running host to generate a client for its version. For repository
changes, see [regenerating the OpenAPI document](../src/ThreatModelForge.Api/README.md#regenerating-the-openapi-document)
and [regenerating the Studio client](../src/ThreatModelForge.Studio/README.md#regenerate-the-api-client).

## Notes for hosting

- The container listens on port **8080**. When [running from source](installation.md#from-source), set the port with `--urls`.
- The API permits CORS from `http://localhost:5199` in every environment; CORS is not access control.
- Model processing is request-scoped, while configured rule packs are loaded at startup. Replicas
  must use the same rule configuration if callers expect consistent results. There is no built-in
  authentication, model store, or tenant isolation. See [Security posture](deployment.md#security-posture).

## See also

- [Studio guide](studio-guide.md): the browser client of this API.
- [Deployment](deployment.md): running the API in containers and Kubernetes.
- [Formats & interoperability](formats.md): the formats the model endpoints speak.
