import ExtensionLogic
import Foundation
import UntrustedText

/// What the Activity page's inspector says about one flow: label and value pairs, all text
/// escaped. The record holds no path, hostname, address or lookup steps, so the inspector shows
/// what it does hold and says what the extension keeps back.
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
      Field(
        label: "Destination",
        value: record.hasHostname
          ? "The system gave a hostname; the extension keeps none"
          : "No hostname given; the extension keeps no address"),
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
