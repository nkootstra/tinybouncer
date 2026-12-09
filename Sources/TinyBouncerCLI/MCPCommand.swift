import ArgumentParser

/// A command that serves MCP. `run(arguments:console:client:serveMCP:)` handles it, because it
/// needs a client of its own rather than the CLI's.
protocol ServesMCP: ParsableCommand {}

/// `tinybouncer mcp`.
struct MCPCommand: ServesMCP {
  static let configuration = CommandConfiguration(
    commandName: "mcp",
    abstract: "Run the MCP server for AI agents on standard input and output.",
    discussion: """
      The same server as tinybouncer-mcp, with the agent role. Standard output carries only MCP \
      messages. Agent configuration: {"command": "tinybouncer", "args": ["mcp"]}.
      """)
}

/// `tinybouncer-demo mcp`, whose help names the demo tool, so an agent configured from it starts
/// the executable that serves the demo policy.
struct DemoMCPCommand: ServesMCP {
  static let configuration = CommandConfiguration(
    commandName: "mcp",
    abstract: "Run the MCP server for AI agents on standard input and output.",
    discussion: """
      The tinybouncer-mcp server with the agent role, answering from the fictional demo policy. \
      Standard output carries only MCP messages. Agent configuration: \
      {"command": "/absolute/path/to/tinybouncer-demo", "args": ["mcp"]}.
      """)
}
