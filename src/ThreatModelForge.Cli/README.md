# ThreatModelForge.Cli (`tmforge`)

Use the [quick start](../../docs/quickstart.md) to create a model and report. For installing a
release or running the CLI container, see [Installation](../../docs/installation.md).

## Common Commands

| To... | Use |
| --- | --- |
| Inspect properties or find an object ID | [`list` and `show`](../../docs/cli-reference.md#list) |
| Edit objects, connections, or pages | [Authoring commands](../../docs/cli-reference.md#authoring-commands) |
| Check findings or create a review report | [`analyze`](../../docs/cli-reference.md#analyze) or [`report`](../../docs/cli-reference.md#report) |
| Preview conversion losses | [`preflight`](../../docs/cli-reference.md#preflight) |
| Drive the engine from an MCP client | [MCP configuration](../../docs/cli-reference.md#mcp) |

Run `tmforge <command> --help` for installed options. See the [complete command index](../../docs/cli-reference.md#command-summary).

## Run

From the repository root with the [pinned SDK](../../global.json):

```bash
dotnet run --project src/ThreatModelForge.Cli -- analyze examples/webshop.tm7 --json
```

See [examples](../../examples/README.md) for rule packs, expected findings, and suppressions.
