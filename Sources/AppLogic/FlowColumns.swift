import ExtensionLogic
import Foundation
import UntrustedText

/// A flow record as one row of the Recent flows table: time, program, hostname, connection and
/// verdict.
///
/// The program is the code ID the extension found, which is whatever the code's builder chose, so
/// it is escaped with `TerminalText` like every other attacker-controlled text. The extension
/// never keeps a hostname, so the hostname column says only whether the system gave one.
public struct FlowColumns: Equatable, Sendable, Identifiable {
  public let id: Int
  public let time: Date
  public let program: String
  public let hostname: String
  public let connection: String
  public let verdict: String
  /// The remote port, when the system gave one.
  public let port: UInt16?
  public let badge: VerdictBadge
  /// Which rule decided, in words; "No rule" when none did or the rules were not asked.
  public let rule: String
  public let record: FlowRecord

  public init(_ record: FlowRecord, id: Int) {
    self.id = id
    self.record = record
    time = record.time
    port = record.remotePort
    badge = VerdictBadge(record)
    rule = Self.rule(record.policy)
    program = Self.program(record.identity) + (record.onBehalfOfApp ? " (on its behalf)" : "")
    hostname = record.hasHostname ? "Given" : "Not given"
    let proto =
      switch record.socketProtocol {
      case 6: "TCP"
      case 17: "UDP"
      default: "Protocol \(record.socketProtocol)"
      }
    let direction =
      switch record.direction {
      case .outbound: "out"
      case .inbound: "in"
      case .unknown: "either way"
      }
    connection = "\(proto) \(direction), port \(record.remotePort.map(String.init) ?? "unknown")"
    verdict =
      switch record.verdict {
      case .allow: "Allowed"
      case .drop: "Dropped"
      }
  }

  /// The deciding rule's id shortened; "No rule" when none decided, "Not asked" before the rules were.
  private static func rule(_ policy: PolicyOutcome?) -> String {
    guard let policy else { return "Not asked" }
    if let id = policy.ruleID { return "Rule \(id.uuidString.prefix(8))" }
    return "No rule"
  }

  private static func program(_ identity: FlowIdentity) -> String {
    switch identity {
    case .code(let codeID?, _): escaped(codeID)
    case .code(nil, let anchor): "Unnamed code (\(escaped(anchor)))"
    case .issue(let label): "No identity: \(escaped(label))"
    case .pending: "Looking up…"
    case .gone: "Exited before lookup"
    case .noToken: "No audit token"
    case .skipped: "Not looked up"
    }
  }

  private static func escaped(_ text: String) -> String {
    TerminalText.sanitized(text, limit: FlowLine.valueLimit)
  }
}
