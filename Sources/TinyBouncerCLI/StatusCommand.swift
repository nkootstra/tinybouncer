import ArgumentParser
import ControlAPI
import TinyBouncerClient
import UntrustedText

struct StatusCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "status",
    abstract: "Show whether the firewall is filtering, its mode, profile and versions.",
    discussion: "Calls getStatus.")

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let status = try await client.status()
    try output.show(.status(status), text: TerminalText.table(status.rows))
    return ExitStatus.success
  }
}
