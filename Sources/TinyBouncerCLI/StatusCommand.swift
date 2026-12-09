import ArgumentParser
import ControlAPI
import ControlClient
import Foundation
import UntrustedText

struct StatusCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "status",
    abstract: "Show whether the firewall is filtering, its mode, profile and versions.",
    discussion: "Calls getStatus.")

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) {
    let status = try await client.status()
    try output.show(.status(status), text: Self.text(for: status))
  }

  private static func text(for status: Status) -> String {
    let filter =
      switch status.filter {
      case .running: "running"
      case .off: "off"
      case .paused(let until): "paused until \(until.formatted(.iso8601))"
      }
    return TerminalText.table([
      ["Filter", filter],
      ["Mode", status.mode.rawValue],
      ["Active profile", status.activeProfile ?? "none"],
      ["Extension", status.extensionHealth.rawValue],
      ["API version", String(status.apiVersion)],
      ["Product version", status.productVersion],
    ])
  }
}
