import ExtensionLogic
import Foundation
import UntrustedText

/// What the Activity page's inspector says about one flow: label and value pairs, all text
/// escaped. The hostname, address and path come from the extension's memory and are
/// attacker-controlled, so each is escaped here, as the other values are.
public struct FlowDetail: Equatable, Sendable {
  public struct Field: Equatable, Sendable, Identifiable {
    public let label: String
    public let value: String
    public var id: String { label }
  }

  public let fields: [Field]

  public init(_ row: FlowColumns) {
    let record = row.record
    var fields = [
      Field(label: "Program", value: row.program),
      Field(label: "Code identity", value: Self.anchor(record.identity)),
      Field(label: "App", value: row.appName),
      Field(label: "Program path", value: record.executablePath.map(Self.path) ?? "Not known"),
      Field(
        label: "Hostname",
        value: record.hostname.map(FlowColumns.escaped)
          ?? (record.hasHostname ? "Given" : "Not given")),
      Field(label: "Address", value: record.remoteAddress.map(FlowColumns.escaped) ?? "Not known"),
      Field(label: "Port", value: row.port.map(String.init) ?? "Unknown"),
      Field(label: "Direction", value: Self.direction(record.direction)),
      Field(label: "Verdict", value: row.badge.label),
    ]
    if let policy = record.policy {
      fields.append(Field(label: "Rule", value: policy.ruleID?.uuidString ?? "No rule decided"))
      fields.append(Field(label: "Reason", value: policy.reason.rawValue))
      fields.append(Field(label: "Stage", value: policy.stage.rawValue))
    }
    if let micros = record.lookupMicroseconds {
      fields.append(Field(label: "Lookup", value: FlowLine.milliseconds(micros)))
    }
    self.fields = fields
  }

  private static func path(_ path: String) -> String {
    TerminalText.sanitized(path, limit: FlowLine.pathLimit * 2)
  }

  private static func direction(_ direction: FlowDirection) -> String {
    switch direction {
    case .outbound: "Outbound"
    case .inbound: "Inbound"
    case .unknown: "Not given"
    }
  }

  private static func anchor(_ identity: FlowIdentity) -> String {
    switch identity {
    case .code(_, let anchor): TerminalText.sanitized(anchor, limit: FlowLine.valueLimit)
    default: "Not known"
    }
  }
}
