import Foundation
import TinyBouncerClient
import TinyBouncerMCP

@main
enum TinyBouncerMCPServer {
  static func main() async {
    exit(await MCPServer(client: .system(), servesDemoData: false).serveStandardIO())
  }
}
