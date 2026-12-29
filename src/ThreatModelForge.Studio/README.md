# Threat Model Forge Studio

To edit a model, use the [Studio guide](../../docs/studio-guide.md). This directory contains the
React and TypeScript editor built with [React Flow](https://reactflow.dev). It runs against the
HTTP API, a browser WASM engine, or the VS Code extension's local worker.

The .NET build produces the SPA and serves it from `ThreatModelForge.Api` (`wwwroot`), so
`dotnet build dirs.proj` builds the API **and** this UI into one hosted artifact.

## Run

Use the [source build prerequisites](../../docs/installation.md#from-source). In one terminal,
start the API from the repository root:

```bash
dotnet run --project src/ThreatModelForge.Api -- --urls http://localhost:5205
```

In a second terminal, also from the repository root:

```bash
cd src/ThreatModelForge.Studio
npm ci
npm run dev
```

Open `http://localhost:5199` for hot reload. For static WASM builds, see [Deployment](../../docs/deployment.md#studio-static-demo-in-browser-engine-no-backend).
For the extension build, see [contributor instructions](../README.md#vs-code-extension-development).

## Local Copilot

The optional browser launcher uses a separate local origin and a per-request GitHub Copilot SDK
worker. Start the API on port 5205 as above (or stage the browser WASM engine), install the Studio
npm dependencies, and use Python 3.11+ and [GitHub CLI](https://cli.github.com/) on `PATH`.
From this directory on macOS/Linux:

```bash
python3 -m venv obj/copilot-env
obj/copilot-env/bin/python -m pip install -r scripts/requirements-copilot.txt
obj/copilot-env/bin/python -m copilot download-runtime
obj/copilot-env/bin/python -I scripts/copilot_session.py --check
TMFORGE_COPILOT_PYTHON="$PWD/obj/copilot-env/bin/python" npm run copilot
```

`download-runtime` prepares the runtime pinned by the installed SDK. Studio prefers that cached
runtime over `copilot` on `PATH` because the standalone CLI may speak a different protocol.
`TMFORGE_COPILOT_RUNTIME` overrides both. `--check` tests the runtime handshake without checking
your account or sending a prompt. If it reports a protocol mismatch, check the override and rerun
`download-runtime` in the same Python environment.

Open `http://127.0.0.1:5211/`. This origin has separate browser recovery storage. Open your model
there and choose **Copilot**. Studio checks the SDK account and available models. If needed, choose
**Sign in with GitHub**, copy the code and approve it at `https://github.com/login/device` with a
Copilot-enabled account. The local worker runs `gh auth login --web` only on request. GitHub CLI
manages the shared sign-in and credential storage; Studio never receives an access token in the UI.
Use **Check again** after signing in elsewhere or fixing setup. Restart the launcher if its `PATH`
or Python environment changed. See the [Studio guide](../../docs/studio-guide.md#github-copilot).

`TMFORGE_STUDIO_PORT` changes the local port. The launcher does not install software or enable
the assistant on other builds.

Use only on a trusted single-user machine. Do not forward or expose this port. The launcher serves
the compiled UI on loopback, proxies `/v1/` to the local engine, and accepts one same-origin Copilot
operation at a time. Origin checks are not authentication for local processes. Status and login
requests have empty bodies. Each Send starts an isolated SDK session with tools and project
instructions disabled. Cancelling or closing the panel interrupts the worker. Prompts go over stdin,
not command-line arguments. Normal Studio and VS Code require neither this worker nor Python.

From the repository root, run `node --test test/studio/copilot.test.mjs` for the middleware and
`python3 -B test/studio/test_copilot_session.py` for the worker (Python 3.11+, no SDK required).
With the launcher, Chrome and Playwright Core available, set
`TMFORGE_COPILOT_BROWSER=http://127.0.0.1:5211/` for the UI cases. They simulate account status,
device approval and chat replies; no GitHub login or model calls are needed for these checks.

### Browser review regression

With the above servers running and an existing Chrome and Playwright Core installation, run
`node test/studio/review.mjs` from the repository root. Set `NODE_PATH` to the `node_modules`
directory containing `playwright-core` if it is installed separately. Pass a local static Studio URL
as the first argument to test a staged WASM build instead. The script opens fresh browser contexts
and uses only synthetic models. It complements `npm test` with real flow hit targets, authored label
placement, workflow sizing, Rules and Results tab state, linked findings, keyboard return, and
decision links in light and dark layouts.

## Regenerate the API client

After changing the `/v1` contract, refresh the typed client from the engine's OpenAPI doc:

```bash
npm run gen:api      # openapi-typescript ../ThreatModelForge.Api/openapi/v1.json -> src/dfd/engine/schema.d.ts
```

## Engine Integration

- [`src/dfd/engineClient.ts`](src/dfd/engineClient.ts): interface and exports for the HTTP, WASM,
  and offline clients. Browser startup prefers HTTP, then staged WASM, then offline authoring.
  A `VITE_DEMO=true` build skips HTTP probing; the extension supplies its engine through `EditorHost`.
- [`src/dfd/mapping.ts`](src/dfd/mapping.ts): maps React Flow nodes/edges to and from `tmforge-json`.

## Stack

Vite 8 + React 19 + TypeScript + `@xyflow/react` v12 (MIT). No UI kit; plain CSS.

## Ownership and Security

Foreign-format parsing, threat generation, and native-save validation live in the shared .NET engine.
Browser recovery and file operations belong to the client; VS Code owns them in extension mode.
The HTTP API has no built-in authentication or model store. See its
[security posture](../../docs/deployment.md#security-posture) before shared hosting.
