import ArgumentParser

/// `tinybouncer mcp`. `run(arguments:console:client:serveMCP:)` handles it, because it needs a
/// client of its own rather than the CLI's.
struct MCPCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "mcp",
    abstract: "Run the MCP server for AI agents on standard input and output.",
    discussion: """
      The same server as tinybouncer-mcp, with the agent role. Standard output carries only MCP \
      messages. Agent configuration: {"command": "tinybouncer", "args": ["mcp"]}.
      """)
}
