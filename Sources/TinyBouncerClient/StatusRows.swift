import ControlAPI
import Foundation

extension FirewallStatus {
  /// The label and value rows that `tinybouncer status` and the MCP server's `get_status` show
  /// as a table, unescaped: the active profile and product version are untrusted text.
  package var rows: [[String]] {
    let filter =
      switch filter {
      case .running: "running"
      case .off: "off"
      case .paused(let until): "paused until \(until.formatted(.iso8601))"
      }
    return [
      ["Filter", filter],
      ["Mode", mode.rawValue],
      ["Active profile", activeProfile ?? "none"],
      ["Extension", extensionHealth.rawValue],
      ["API version", String(apiVersion)],
      ["Product version", productVersion],
    ]
  }
}
