import Foundation
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerMCP

@main
enum TinyBouncerTool {
  static func main() async {
    let environment = ProcessInfo.processInfo.environment
    let code = await run(
      arguments: Array(CommandLine.arguments.dropFirst()), console: .standard,
      client: { ControlClient(environment: environment, caller: $0) },
      serveMCP: { await MCPServer(client: $0).serveStandardIO() })
    exit(code)
  }
}
