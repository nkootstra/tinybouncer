import ControlAPI
import Foundation
import TinyBouncerClient
import UntrustedText

extension ToolDefinition {
  /// Wraps `getStatus`.
  static let getStatus = ToolDefinition(
    name: "get_status", call: .getStatus,
    description: """
      Show whether the Tiny Bouncer firewall is filtering connections, its mode for connections \
      no rule covers, the active profile, the health of its system extension and its versions. \
      Read-only; calls the Control API's getStatus.
      """,
    annotations: .readOnly
  ) { arguments, client throws(ControlError) in
    _ = try arguments.request(.getStatus)
    let status = try await client.status()
    return try .answer(status, text: TerminalText.table(status.rows))
  }
}
