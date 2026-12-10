import Foundation
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerMCP

@main
enum TinyBouncerTool {
  static func main() async {
    let code = await run(
      arguments: Array(CommandLine.arguments.dropFirst()), console: .standard,
      client: { need in .system(need.kind) },
      serveMCP: { await MCPServer(client: $0, servesDemoData: false).serveStandardIO() })
    exit(code)
  }
}
