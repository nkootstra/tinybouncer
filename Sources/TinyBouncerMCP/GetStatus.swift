import ControlAPI
import ControlAPISchema
import Foundation
import TinyBouncerClient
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
      return ToolResult(
        structuredContent: structured, text: TerminalText.table(status.rows), isError: false)
    })
}
