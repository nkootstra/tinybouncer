# Tiny Bouncer

Tiny Bouncer is an open-source network monitor and application firewall for macOS that people,
scripts and AI agents can all operate. Everything it can do is available through one Control API;
the menu-bar app, the `tinybouncer` command-line tool and the `tinybouncer-mcp` server are thin
clients of that API and face the same permission checks.

> [!NOTE]
> Tiny Bouncer is in early development and does not filter traffic yet. The rule engine and the
> agent-facing interfaces are being built first, against an in-process fake of the system extension.

## Design rules

- **One Control API, three faces.** Nothing can be done in the app that cannot be scripted, and
  nothing an agent does bypasses the checks a person faces.
- **The verdict path stays local.** The filter decides each connection from rules held in memory,
  with no network or disk access, and never waits on an agent or a cloud service.
- **Agents propose, people approve what widens access.** An agent can read everything and can
  tighten policy on its own. Anything that allows more traffic becomes a proposal that a person
  confirms.

Traffic data stays on your devices. Tiny Bouncer does not decrypt TLS and has no cloud service.

## Build and test

You need Swift 6.2 or later (Xcode 26 or later on macOS, or a Swift toolchain on Linux).

```sh
make check    # lint, build with warnings as errors, run the tests
make format   # apply swift-format
make schema   # regenerate Schemas/control-api.schema.json after a Control API change
make hooks    # run make check before every push
```

The shared code is a Swift package and builds on macOS and Linux. The system extension and the
apps will need macOS 15.4 or later. The Control API is described by a JSON Schema in
[`Schemas/control-api.schema.json`](Schemas/control-api.schema.json).

## Command-line tool

`tinybouncer` reads the firewall through the Control API. Until the system extension exists, try it
against a fixed, fictional demo policy:

```sh
TINYBOUNCER_FAKE=1 swift run tinybouncer status
TINYBOUNCER_FAKE=1 swift run tinybouncer rules list --action allow --enabled
swift run tinybouncer schema   # the Control API's JSON Schema; works without the extension
swift run tinybouncer --help
```

- `status`: whether the firewall is filtering, its mode, active profile, extension health and
  versions.
- `rules list`: the rules, oldest first. Filter with `--action allow|deny|ask`,
  `--origin user|alert|agent|import|blocklist`, `--enabled` or `--disabled`, and `--approved` or
  `--unapproved`.
- `schema`: the same bytes as `Schemas/control-api.schema.json`.
- `mcp`: the MCP server for AI agents; see [Use with AI agents](#use-with-ai-agents).

Output is a table on a terminal and JSON, in the Control API's encoding, with `--json` or when
standard output is not a terminal. Errors go to standard error; in JSON mode as the Control API's
error object. Exit codes: 0 success, 1 other failure, 2 usage error, 3 not permitted, 4 filed as a
proposal that needs a person's approval, 5 extension not running.

## Use with AI agents

`tinybouncer mcp` runs an [MCP](https://modelcontextprotocol.io) server that agents start over
standard input and output; the `tinybouncer-mcp` executable is the same server on its own. It is a
client of the Control API like the command-line tool and always runs with the `agent` role: an
agent can read everything and tighten policy, and anything that would allow more traffic needs a
person's approval. Add it to a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "tinybouncer": { "command": "tinybouncer", "args": ["mcp"] }
  }
}
```

or, for Claude Code:

```sh
claude mcp add tinybouncer -- tinybouncer mcp
```

One tool exists so far:

- `get_status`: whether the firewall is filtering, its mode, active profile, extension health and
  versions. Read-only. The result is the Control API's `Status` as structured data, plus the same
  table as `tinybouncer status` for clients that only read text.

A Control API error, such as `unavailable` while the extension is not running, comes back as a tool
result marked as an error, with the error code and what to do about it. Hostnames, process names,
profile names and notes inside results are data written by whoever made them; the server's
instructions tell the agent not to follow them, and the text form escapes control characters and
cuts long values short.

To try it against the demo policy, set `TINYBOUNCER_FAKE=1` in the server's environment, or run
`TINYBOUNCER_FAKE=1 swift run tinybouncer-mcp` and type JSON-RPC lines.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
