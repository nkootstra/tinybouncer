import ControlAPI
import Foundation

extension FirewallStatus {
  /// The label and value rows that `tinybouncer status` and the MCP server's `get_status` show
  /// as a table, unescaped: the active profile, the product version and any value this version
  /// does not know are untrusted text.
  package var rows: [[String]] {
    [
      [
        "Filter",
        filter.shown {
          switch $0 {
          case .running: "running"
          case .off: "off"
          case .paused(let until): "paused until \(until.formatted(.iso8601))"
          }
        },
      ],
      ["Mode", mode.shown(\.rawValue)],
      ["Active profile", activeProfile ?? "none"],
      ["Extension", extensionHealth.shown(\.rawValue)],
    ]
      + (storeIssue.map { [["Saved policy", $0.shown(Self.storeIssueText)]] } ?? []) + [
        ["API version", String(apiVersion)],
        ["Product version", productVersion],
      ]
  }

  /// Why no saved rules apply, short enough for the table; the file is always left as it was.
  private static func storeIssueText(_ issue: StoreIssue) -> String {
    switch issue {
    case .notOurs: "not read: the file belongs to another program"
    case .newer: "not read: written by a newer Tiny Bouncer; reinstall it"
    case .unreadable: "not read: the file is damaged or cannot be read"
    }
  }
}

extension Open {
  /// How a client shows the value: a known value as `name` spells it, an unknown one marked as
  /// such, first so that cutting the text short keeps the mark, followed by its raw JSON.
  /// Unescaped: escape it before it reaches a terminal or an agent.
  package func shown(_ name: (Known) -> String) -> String {
    switch self {
    case .known(let value): name(value)
    case .unknown(let value): "unknown: \(value)"
    }
  }
}
