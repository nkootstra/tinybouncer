import FakeExtension
import Foundation
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerMCP

/// The `tinybouncer` commands against a fake extension serving the fictional demo policy, for
/// trying the tools and the MCP server before the system extension exists. Never packaged.
@main
enum TinyBouncerDemo {
  static func main() async {
    let code = await run(
      arguments: Array(CommandLine.arguments.dropFirst()), console: .standard, tool: .demo,
      client: { .fake($0.kind, role: $0.demoRole) },
      serveMCP: { await MCPServer(client: $0, servesDemoData: true).serveStandardIO() })
    exit(code)
  }
}
