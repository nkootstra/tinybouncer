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
      ["Agent access", agentAccessText],
      ["Narrow allows", narrowAllowText],
      ["Active profile", activeProfile ?? "none"],
      ["Extension", extensionHealth.shown(\.rawValue)],
    ]
      + (storeIssue.map { [["Saved policy", $0.shown(Self.storeIssueText)]] } ?? [])
      + (auditIssue.map { [["Audit log", $0.shown(Self.auditIssueText)]] } ?? []) + [
        ["API version", String(apiVersion)],
        ["Product version", productVersion],
      ]
  }

  /// Whether AI agents may use the MCP server; an older service that does not report it is never
  /// shown as on. Off because the saved policy was not read says so.
  private var agentAccessText: String {
    switch agentAccess {
    case nil: "not reported"
    case .known(.off) where storeIssue != nil: "off: the saved policy was not read"
    case .known(.off): "off: the MCP server is refused"
    case let access?: access.shown(\.rawValue)
    }
  }

  /// Whether an agent may make a narrow allow without a person; an older service that does not
  /// report it is never shown as on.
  private var narrowAllowText: String {
    switch agentNarrowAllow {
    case nil: "not reported"
    case .known(.off) where storeIssue != nil: "off: the saved policy was not read"
    case .known(.off): "off: every allow an agent asks for waits for a person"
    case .known(.on): "on: an agent may allow one program to one host and port for up to an hour"
    case let setting?: setting.shown(\.rawValue)
    }
  }

  /// What is wrong with the audit log, short enough for the table; the rules still apply.
  private static func auditIssueText(_ issue: AuditIssue) -> String {
    switch issue {
    case .unreadableEntries: "damaged: some entries cannot be read; the rules still apply"
    }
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
