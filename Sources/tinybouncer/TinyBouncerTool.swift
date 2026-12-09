import ControlClient
import Foundation
import TinyBouncerCLI

@main
enum TinyBouncerTool {
  static func main() async {
    let client = ControlClient(environment: ProcessInfo.processInfo.environment, caller: .cli)
    let code = await run(
      arguments: Array(CommandLine.arguments.dropFirst()), client: client, console: .standard)
    exit(code)
  }
}
