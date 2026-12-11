import ControlAPI
import Foundation
import TinyBouncerCore

/// One connection alert in the app's words: who wants to reach what, and how many connections
/// wait. Everything that came from the program or the flow, a name, a path, a host, is escaped
/// and capped (`DetailField`), after a label of the app's own, so nothing in it can read as the
/// app's own sentence or a button.
public struct AlertCard: Identifiable, Hashable, Sendable {
  /// What the program is, as the extension verified it.
  public enum Program: Hashable, Sendable {
    /// Signed by a team: the signing identifier is shown, and the whole code ID below it.
    case signed
    /// Part of macOS, signed by Apple's own anchor.
    case apple
    /// Signed ad hoc, so no one vouches for who made it.
    case adHoc
    /// No signature that names it, found by its executable path only.
    case unsigned
    /// Nothing names it.
    case unknown
  }

  public let id: UUID
  /// The alert's own facts, kept to build the choices from.
  public let alert: ConnectionAlert
  public let program: Program
  /// A line that says what this is, in the app's words: "A program wants to connect", "An Apple
  /// program wants to connect", "A program that is not signed wants to connect".
  public let headline: String
  /// The program: its name as the signature gives it (or its path, unsigned), then its code ID.
  public let programFields: [DetailField]
  /// The far end: the name asked for, or the address.
  public let host: DetailField
  public let port: DetailField
  public let networkProtocol: DetailField
  /// How many connections wait, or came while the person was away, in the app's words.
  public let waiting: String
  /// What is wrong with the program's identity, in the extension's words, escaped.
  public let issues: [DetailField]
  public let isSummary: Bool
  public let isMissed: Bool
  /// Whether the alert can be answered, as a rule when it was missed: this app reads its kind and
  /// status. An alert of a kind or status a newer extension added is shown but offers nothing.
  public let canAnswer: Bool

  public init(_ alert: ConnectionAlert) {
    id = alert.id
    self.alert = alert
    isSummary = alert.kind == .known(.summary)
    isMissed = alert.status == .known(.missed)
    canAnswer = Self.knows(alert)

    let name: String?
    switch alert.codeID?.form {
    case .team(_, let signingID)?: (program, name) = (.signed, signingID)
    case .platform(let signingID)?: (program, name) = (.apple, signingID)
    case .adHoc?: (program, name) = (.adHoc, nil)
    case nil: (program, name) = (alert.path == nil ? .unknown : .unsigned, nil)
    }
    switch program {
    case .signed: headline = "A program wants to connect"
    case .apple: headline = "An Apple program wants to connect"
    case .adHoc: headline = "A program with no maker you can check wants to connect"
    case .unsigned: headline = "A program that is not signed wants to connect"
    case .unknown: headline = "A program Tiny Bouncer cannot identify wants to connect"
    }
    var fields: [DetailField] = []
    if let name { fields.append(DetailField("Program", name, limit: RuleWords.identifyingLimit)) }
    if let codeID = alert.codeID {
      fields.append(DetailField("Signed as", codeID.text, limit: RuleWords.identifyingLimit))
    }
    if let path = alert.path {
      fields.append(DetailField("Executable", path, limit: RuleWords.identifyingLimit))
    }
    if fields.isEmpty { fields.append(DetailField("Program", "unknown")) }
    programFields = fields
    if let hostname = alert.hostname, !hostname.isEmpty {
      host = DetailField("Host", hostname, limit: RuleWords.identifyingLimit)
    } else if let address = alert.address {
      host = DetailField("Address", address.description, limit: RuleWords.identifyingLimit)
    } else {
      host = DetailField("Host", "not known")
    }
    port = DetailField("Port", alert.port.map { String($0) } ?? "none")
    networkProtocol = DetailField(
      "Protocol", Self.words(alert.protocol, alert.direction))
    waiting = Self.waitingWords(alert)
    issues = alert.issues.map { DetailField("Identity", $0) }
  }

  private static func knows(_ alert: ConnectionAlert) -> Bool {
    if case .unknown = alert.kind { return false }
    if case .unknown = alert.status { return false }
    return true
  }

  private static func words(_ networkProtocol: NetworkProtocol, _ direction: Direction) -> String {
    let name =
      switch networkProtocol {
      case .tcp: "TCP"
      case .udp: "UDP"
      case .icmp: "ICMP"
      }
    return direction == .incoming ? name + ", incoming" : name
  }

  private static func waitingWords(_ alert: ConnectionAlert) -> String {
    func connections(_ count: Int) -> String {
      count == 1 ? "1 connection" : "\(count) connections"
    }
    switch alert.status {
    case .known(.missed):
      let missed = alert.missedFlows + alert.waiting
      return missed == 0
        ? "Nobody answered in time, and the connection went through."
        : "\(connections(missed)) went through while you were away."
    case .known(.open):
      var text = "\(connections(alert.waiting)) waiting"
      if alert.kind == .known(.summary) { text += ", to \(alert.places) places" }
      return text
    case .unknown:
      return "\(connections(alert.waiting)) waiting"
    }
  }
}
