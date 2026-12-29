# Threat Model Forge (`tmforge`)

Draw data-flow diagrams, review security findings, and share threat reports. Open an existing
Microsoft Threat Modeling Tool (`.tm7`) file or start a new model on Linux, macOS, or Windows.

![.NET 10](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white)
![platforms: Linux · macOS · Windows](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-2b90d9)
![arch: x64 · arm64](https://img.shields.io/badge/arch-x64%20%C2%B7%20arm64-2b90d9)
[![license: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE.md)

## Try it

**[Open Studio in your browser](https://hacks4snacks.github.io/tmforge/)**. Choose **Open File**
to inspect a model, then **Analyze** to review its findings. No install or account is required;
the demo processes the model in your browser. The [quick start](https://hacks4snacks.github.io/tmforge/docs/quickstart/) walks through
creating a model and its first report.

Already using the CLI? Run this from a checkout to review the [sample webshop](https://github.com/Hacks4Snacks/tmforge/blob/main/examples/README.md):

```bash
tmforge analyze examples/webshop.tm7
tmforge report examples/webshop.tm7 --out webshop.html
```

Open `webshop.html` to read the report. An analysis finding describes the model; it does not
verify a control in the running system.

## Documentation

| To... | Read |
| --- | --- |
| Draw a diagram, triage threats, or compare revisions | [Studio guide](https://hacks4snacks.github.io/tmforge/docs/studio-guide/) |
| Keep native templates and decisions, or convert to another format | [Formats and fidelity](https://hacks4snacks.github.io/tmforge/docs/formats/) |
| Script edits, diff models in Git, or use MCP | [CLI reference](https://hacks4snacks.github.io/tmforge/docs/cli-reference/) |
| Gate a pull request on findings | [Analysis rules and CI](https://hacks4snacks.github.io/tmforge/docs/analysis-rules/#ci-integration) |
| Model a system with Copilot | [Strider plugin](https://github.com/Hacks4Snacks/tmforge/blob/main/plugins/tmforge/README.md) |

See the [documentation index](https://hacks4snacks.github.io/tmforge/docs/) for all guides, including the HTTP API.

## Install

For the CLI, download the archive for your OS and architecture from
[GitHub Releases](https://github.com/Hacks4Snacks/tmforge/releases/latest) and
[verify its checksum](https://hacks4snacks.github.io/tmforge/docs/installation/#verify-the-download) before extracting it.
The binaries do not require .NET. See [Installation](https://hacks4snacks.github.io/tmforge/docs/installation/) for platform requirements.

In VS Code, install [Threat Model Forge](https://marketplace.visualstudio.com/items?itemName=hacks4snacks.tmforge)
and open a `.tm7` or `.tmforge.json` file. See the [extension guide](https://github.com/Hacks4Snacks/tmforge/blob/main/src/ThreatModelForge.Vscode/README.md).

## Build & test

To work on the project itself, install the [source build prerequisites](https://hacks4snacks.github.io/tmforge/docs/installation/#from-source),
then run these commands from the repository root:

```bash
dotnet build dirs.proj
dotnet test dirs.proj --no-build
```

See the [contributor guide](https://github.com/Hacks4Snacks/tmforge/blob/main/src/README.md) for project layout, build options, and extension tests.

## Containers

To run Studio and the API on your machine:

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/hacks4snacks/tmforge
```

Open `http://localhost:8080/`. The API has **no built-in authentication**. Follow the
[deployment guide](https://hacks4snacks.github.io/tmforge/docs/deployment/#security-posture) before making it available to others.

## Security

Report vulnerabilities privately using the [security policy](https://github.com/Hacks4Snacks/tmforge/blob/main/SECURITY.md).

## License

[MIT](LICENSE.md).
