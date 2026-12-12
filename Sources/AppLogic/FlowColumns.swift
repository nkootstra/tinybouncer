import ExtensionLogic
import Foundation
import UntrustedText

/// A flow record as one row of the Recent flows table: time, app, destination, connection and
/// verdict.
///
/// The program is the code ID the extension found, which is whatever the code's builder chose, so
/// it is escaped with `TerminalText` like every other attacker-controlled text; so are the app's
/// name, the hostname and the address, which the extension keeps in memory. The destination is
/// the hostname, else the address.
public struct FlowColumns: Equatable, Sendable, Identifiable {
  public let id: Int
  public let time: Date
  public let program: String
  /// The app's name: the `.app` bundle's, else the executable's file name, else the program.
  public let appName: String
  /// The path the app's icon is read from, never shown as text: the `.app` bundle's, else the
  /// executable's. Nil when the extension gave no path.
  public let iconPath: String?
  /// The hostname, else the address, else "Not given".
  public let destination: String
  /// The hostname and the address, escaped, as the filter's `host:` reads them.
  public let host: [String]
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
    let hostname = record.hostname.map(Self.escaped)
    let address = record.remoteAddress.map(Self.escaped)
    destination = hostname ?? address ?? (record.hasHostname ? "Given" : "Not given")
    host = [hostname, address].compactMap { $0 }
    let place = AppPlace(path: record.executablePath)
    appName = place.name.map(Self.escaped) ?? program
    iconPath = place.iconPath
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

  static func escaped(_ text: String) -> String {
    TerminalText.sanitized(text, limit: FlowLine.valueLimit)
  }
}

/// Where an app is, read from its executable's path: the `.app` bundle holding it, if any.
struct AppPlace: Equatable {
  /// The bundle's or the file's name without `.app`; nil without a path.
  let name: String?
  /// The bundle's path, else the executable's.
  let iconPath: String?

  init(path: String?) {
    guard let path, path.hasPrefix("/") else {
      name = nil
      iconPath = nil
      return
    }
    let parts = path.split(separator: "/", omittingEmptySubsequences: true)
    // The outermost bundle, as the system names an app by it, not a helper nested inside.
    if let index = parts.firstIndex(where: { $0.hasSuffix(".app") && $0.count > 4 }) {
      name = String(parts[index].dropLast(4))
      iconPath = "/" + parts[...index].joined(separator: "/")
    } else if let last = parts.last {
      name = String(last)
      iconPath = path
    } else {
      name = nil
      iconPath = nil
    }
  }
}
