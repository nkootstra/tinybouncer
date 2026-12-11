import Foundation
import TinyBouncerCore

/// What an alert is about. A newer service may add values.
public enum AlertKind: String, Hashable, Sendable, Codable, CaseIterable {
  /// One program reaching one place, port and protocol.
  case single
  /// A program that reached more places than it may ask about one by one; `places` counts them.
  case summary
}

/// Whether an alert waits for a person. A newer service may add values.
public enum AlertStatus: String, Hashable, Sendable, Codable, CaseIterable {
  /// Flows are held for the answer.
  case open
  /// Nobody answered in time and the flows were let through; the alert is kept to be answered
  /// as a rule.
  case missed
}

extension AlertKind: ExtensibleValue {}
extension AlertStatus: ExtensibleValue {}

/// A connection nobody has a rule for, and the question it asks of a person: let it through or
/// not, and for how long. The system extension tells the service about each one it holds flows
/// for; only an `admin` caller, the app, lists and answers them.
///
/// The facts are the extension's own, from the flow and its code identity. The answer is built
/// from them (see `AlertChoice`), so a client cannot name another program than the one waiting.
///
/// Read tolerantly, like every answer: fields this version does not know are ignored, and a newer
/// `kind` or `status` is kept as unknown. Text in it, such as `hostname` and `path`, comes from the
/// program that asked and must be escaped before it is shown.
public struct ConnectionAlert: Identifiable, Hashable, Sendable {
  /// The most Unicode scalars of `issues` the service keeps, and of each one.
  public static let maximumIssues = 8
  public static let maximumIssueLength = 200

  public var id: UUID
  public var kind: Open<AlertKind>
  public var status: Open<AlertStatus>
  /// When the alert opened. Whole seconds.
  public var openedAt: Date {
    get { storedOpenedAt.date }
    set { storedOpenedAt = WholeSecondDate(newValue) }
  }
  /// The code ID of the program, when it has one.
  public var codeID: CodeID?
  /// The executable path of a program without a code ID.
  public var path: String?
  /// The hostname the program asked for.
  public var hostname: String?
  /// The address of the far end.
  public var address: InternetAddress?
  /// The service port; none for `icmp`.
  public var port: UInt16?
  public var `protocol`: NetworkProtocol
  public var direction: Direction
  public var owner: ProcessOwner
  /// How many places a `summary` stands for; 1 for a single alert.
  public var places: Int
  /// How many flows are held for the answer.
  public var waiting: Int
  /// How many flows came after the alert was missed and were let through unasked.
  public var missedFlows: Int
  /// What is wrong with the program's identity, in the extension's words, such as `unsigned` or
  /// `changed`; at most `maximumIssues` of at most `maximumIssueLength` scalars each.
  public var issues: [String]
  private var storedOpenedAt: WholeSecondDate

  public init(
    id: UUID, kind: AlertKind = .single, status: AlertStatus = .open, openedAt: Date,
    codeID: CodeID? = nil, path: String? = nil, hostname: String? = nil,
    address: InternetAddress? = nil, port: UInt16?, protocol: NetworkProtocol = .tcp,
    direction: Direction = .outgoing, owner: ProcessOwner = .me, places: Int = 1,
    waiting: Int = 1, missedFlows: Int = 0, issues: [String] = []
  ) {
    self.id = id
    self.kind = .known(kind)
    self.status = .known(status)
    self.storedOpenedAt = WholeSecondDate(openedAt)
    self.codeID = codeID
    self.path = path
    self.hostname = hostname
    self.address = address
    self.port = port
    self.protocol = `protocol`
    self.direction = direction
    self.owner = owner
    self.places = places
    self.waiting = waiting
    self.missedFlows = missedFlows
    self.issues = issues
  }

  /// The connection that opened the alert, as the rules decide it, with no helper process.
  public var connection: ConnectionAttempt {
    ConnectionAttempt(
      process: ProcessIdentity(codeID: codeID, path: path), owner: owner, remoteHostname: hostname,
      remoteAddress: address, port: port, protocol: `protocol`, direction: direction)
  }
}

extension ConnectionAlert: Codable {
  private enum CodingKeys: String, CodingKey {
    case id, kind, status, codeID, path, hostname, address, port, `protocol`, direction, owner
    case places, waiting, missedFlows, issues
    case storedOpenedAt = "openedAt"
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    id = try container.decode(UUID.self, forKey: .id)
    kind = try container.decode(Open<AlertKind>.self, forKey: .kind)
    status = try container.decode(Open<AlertStatus>.self, forKey: .status)
    storedOpenedAt = try container.decode(WholeSecondDate.self, forKey: .storedOpenedAt)
    codeID = try container.decodeUnlessAbsent(CodeID.self, forKey: .codeID)
    path = try container.decodeUnlessAbsent(String.self, forKey: .path)
    hostname = try container.decodeUnlessAbsent(String.self, forKey: .hostname)
    address = try container.decodeUnlessAbsent(InternetAddress.self, forKey: .address)
    port = try container.decodeUnlessAbsent(UInt16.self, forKey: .port)
    self.protocol = try container.decode(NetworkProtocol.self, forKey: .protocol)
    direction = try container.decode(Direction.self, forKey: .direction)
    owner = try container.decode(ProcessOwner.self, forKey: .owner)
    places = try container.decode(Int.self, forKey: .places)
    waiting = try container.decode(Int.self, forKey: .waiting)
    missedFlows = try container.decode(Int.self, forKey: .missedFlows)
    issues = try container.decodeUnlessAbsent([String].self, forKey: .issues) ?? []
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(kind, forKey: .kind)
    try container.encode(status, forKey: .status)
    try container.encode(storedOpenedAt, forKey: .storedOpenedAt)
    try container.encodeIfPresent(codeID, forKey: .codeID)
    try container.encodeIfPresent(path, forKey: .path)
    try container.encodeIfPresent(hostname, forKey: .hostname)
    try container.encodeIfPresent(address, forKey: .address)
    try container.encodeIfPresent(port, forKey: .port)
    try container.encode(`protocol`, forKey: .protocol)
    try container.encode(direction, forKey: .direction)
    try container.encode(owner, forKey: .owner)
    try container.encode(places, forKey: .places)
    try container.encode(waiting, forKey: .waiting)
    try container.encode(missedFlows, forKey: .missedFlows)
    if !issues.isEmpty { try container.encode(issues, forKey: .issues) }
  }
}

/// What answering an alert did: the verdict the held flows get, the rule it made, if any.
///
/// Read tolerantly: fields this version does not know are ignored.
public struct AlertOutcome: Hashable, Sendable {
  public var alertID: UUID
  /// What the held flows get: the person's verdict, even when another rule outranks the new one.
  public var verdict: AlertVerdict
  /// The rule the answer made, or the rule with the same definition that was there already; none
  /// for `once`.
  public var rule: Rule?
  /// The rule that decides the alert's connection now when it is not `rule`: the answer made a
  /// rule, but another outranks it, so the next flow of this kind is decided by that one.
  public var outrankedBy: UUID?
  /// The audit entry that records the answer.
  public var auditID: UUID

  public init(
    alertID: UUID, verdict: AlertVerdict, rule: Rule? = nil, outrankedBy: UUID? = nil,
    auditID: UUID
  ) {
    self.alertID = alertID
    self.verdict = verdict
    self.rule = rule
    self.outrankedBy = outrankedBy
    self.auditID = auditID
  }
}

extension AlertOutcome: Codable {
  private enum CodingKeys: String, CodingKey {
    case alertID, verdict, rule, outrankedBy, auditID
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      alertID: try container.decode(UUID.self, forKey: .alertID),
      verdict: try container.decode(AlertVerdict.self, forKey: .verdict),
      rule: try container.decodeUnlessAbsent(Rule.self, forKey: .rule),
      outrankedBy: try container.decodeUnlessAbsent(UUID.self, forKey: .outrankedBy),
      auditID: try container.decode(UUID.self, forKey: .auditID))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(alertID, forKey: .alertID)
    try container.encode(verdict, forKey: .verdict)
    try container.encodeIfPresent(rule, forKey: .rule)
    try container.encodeIfPresent(outrankedBy, forKey: .outrankedBy)
    try container.encode(auditID, forKey: .auditID)
  }
}

/// What an audit entry for an answered alert holds: the alert as it was, the person's choice, and
/// whether the client said it had checked that the person was there (Touch ID or password).
///
/// The last is a claim the service records and never checks. Read tolerantly: fields this version
/// does not know are ignored.
public struct AnsweredAlert: Hashable, Sendable {
  public var alert: ConnectionAlert
  public var choice: AlertChoice
  public var presenceChecked: Bool

  public init(alert: ConnectionAlert, choice: AlertChoice, presenceChecked: Bool) {
    self.alert = alert
    self.choice = choice
    self.presenceChecked = presenceChecked
  }
}

extension AnsweredAlert: Codable {
  private enum CodingKeys: String, CodingKey {
    case alert, choice, presenceChecked
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      alert: try container.decode(ConnectionAlert.self, forKey: .alert),
      choice: try container.decode(AlertChoice.self, forKey: .choice),
      presenceChecked: try container.decode(Bool.self, forKey: .presenceChecked))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(alert, forKey: .alert)
    try container.encode(choice, forKey: .choice)
    try container.encode(presenceChecked, forKey: .presenceChecked)
  }
}
