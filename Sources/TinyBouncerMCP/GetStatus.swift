import ControlAPI
import ControlClient
import Foundation
import UntrustedText

extension ToolDefinition {
  /// Wraps `getStatus`.
  static let getStatus = ToolDefinition(
    name: "get_status",
    description: """
      Show whether the Tiny Bouncer firewall is filtering connections, its mode for connections \
      no rule covers, the active profile, the health of its system extension and its versions. \
      Read-only; calls the Control API's getStatus.
      """,
    annotations: Annotations(
      readOnly: true, destructive: false, idempotent: true, openWorld: false),
    inputSchema: Data(#"{"type": "object", "additionalProperties": false}"#.utf8),
    outputSchema: statusSchema(),
    call: { client throws(ControlError) in
      let status = try await client.status()
      guard let structured = try? JSONEncoder().encode(status) else {
        throw .invalidRequest(reason: "The answer could not be encoded as JSON")
      }
      return ToolResult(structuredContent: structured, text: text(for: status), isError: false)
    })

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
