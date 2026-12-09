import Foundation
import TinyBouncerClient
import TinyBouncerMCP

@main
enum TinyBouncerMCPServer {
  static func main() async {
    let client = ControlClient(environment: ProcessInfo.processInfo.environment, caller: .mcp)
    exit(await MCPServer(client: client).serveStandardIO())
  }
}
