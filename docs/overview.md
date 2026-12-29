# Overview

A Threat Model Forge model describes where data moves, which trust boundaries it crosses, and
what controls protect it. Use the diagram to review the design; use findings to track gaps and
record decisions. Start with the [quick start](quickstart.md) for a worked example.

## Choose a tool

| To... | Use | Where the model is processed |
| --- | --- | --- |
| Draw a diagram or review it with a teammate | [Studio](studio-guide.md) | The [public demo](https://hacks4snacks.github.io/tmforge/) runs in your browser. API-backed Studio sends the model to its configured server. |
| Edit a model alongside source code and see findings in Problems | [VS Code extension](../src/ThreatModelForge.Vscode/README.md) | In your VS Code environment, including the remote host for remote workspaces. |
| Script edits, diff revisions, generate reports, or gate a build | [CLI](cli-reference.md) | On the machine or CI runner running `tmforge`. |
| Integrate another application or host Studio | [Engine API](api-reference.md) | On your server. [Protect shared deployments](deployment.md#security-posture); the API has no built-in authentication. |

For Copilot-assisted modeling from source, see the [Strider plugin](../plugins/tmforge/README.md).

## Core concepts

A data-flow diagram uses five building blocks:

| Primitive | DFD meaning | Example |
| --- | --- | --- |
| **Process** | Code that transforms or acts on data | An API, a service, a function |
| **Data store** | Where data rests | A database, a queue, a bucket, a cache |
| **External entity** | An actor or system outside your control | A user, a browser, a third-party API |
| **Trust boundary** | A region where the trust level changes | A VNet, a DMZ, a subnet, a process boundary |
| **Data flow** | A directed connection carrying data | An HTTPS request, a SQL query |

Record properties such as `Protocol` on a flow or `AuthenticationScheme` on a process.
[Analysis rules](analysis-rules.md) check those values and the diagram's connections. Use `Unknown`
when you lack evidence. Accepting a threat documents a decision; it does not fix the condition.

## Choose a file format

- Keep an existing **`.tm7`** in its native format when you need its template and threat register.
- Use **`.tmforge.json`** for a Studio or API model. Use an **authoring manifest** with
  [`tmforge apply`](cli-reference.md#apply) to build a model from reviewable source.
- Exchange diagrams with **draw.io**, **Visio**, or the supported subset of **Threat Dragon v2**.
  **Mermaid and DOT are import-only.** Review the [conversion limits](formats.md) before replacing an original.
