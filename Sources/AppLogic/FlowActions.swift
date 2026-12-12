import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerCore

/// What a person may do with one row of Activity: block the program, block it from one host, allow
/// it to one host, copy. Pure: which of them the row's facts support, and the rule each makes.
/// Whether a rule is applied is the extension's decision, never this type's.
///
/// A rule names a program by its code ID, so a row without one (a path only, a failed lookup)
/// offers none; so does a row that is not an outgoing connection, as the rules would read another
/// port. Every disabled item says why. Names, hosts and addresses are escaped as the table does.
public struct FlowActions: Equatable, Sendable {
  public enum Action: Hashable, Sendable {
    case blockApp, blockHost, allowHost, copyDestination, copyRow
  }

  public struct Item: Equatable, Sendable, Identifiable {
    public let action: Action
    public let title: String
    /// Why the item is disabled, in the app's words; nil when it is enabled.
    public let disabledReason: String?
    public var id: Action { action }
    public var isEnabled: Bool { disabledReason == nil }
  }

  public let items: [Item]
  let facts: Facts

  public init(_ row: FlowColumns) {
    let facts = Facts(row)
    self.facts = facts
    let app = row.appName
    let place = facts.place
    let program = facts.programProblem
    let destination = facts.destinationProblem ?? program
    items = [
      Item(action: .blockApp, title: "Block \(app)", disabledReason: program),
      Item(
        action: .blockHost, title: "Block \(place ?? "this host") for \(app)",
        disabledReason: destination),
      Item(
        action: .allowHost, title: "Allow \(place ?? "this host") for \(app)…",
        disabledReason: destination ?? facts.protocolProblem),
      Item(
        action: .copyDestination, title: "Copy Destination",
        disabledReason: row.host.isEmpty ? "The system gave no hostname or address." : nil),
      Item(action: .copyRow, title: "Copy Row", disabledReason: nil),
    ]
  }

  public func item(_ action: Action) -> Item? { items.first { $0.action == action } }

  /// The rule that blocks the program from every destination, or nil when the row does not
  /// support it. It covers any user's process, any protocol, any port, outgoing.
  public func blockApp() -> FlowRuleChange? {
    guard item(.blockApp)?.isEnabled == true, let codeID = facts.codeID else { return nil }
    let definition = RuleDefinition(
      process: .codeID(codeID), owner: .anyone, remote: .any, ports: .any, protocol: .any,
      direction: .outgoing, action: .deny, priority: .normal)
    return FlowRuleChange(
      rule: NewRule(definition: definition),
      done: "\(facts.app) is blocked from every destination.",
      blocks: true)
  }

  /// The rule that blocks the program from the one host, or the address when there is no
  /// hostname; any protocol and port.
  public func blockHost() -> FlowRuleChange? {
    guard item(.blockHost)?.isEnabled == true, let codeID = facts.codeID,
      let remote = facts.remote, let place = facts.place
    else { return nil }
    let definition = RuleDefinition(
      process: .codeID(codeID), owner: .anyone, remote: remote, ports: .any, protocol: .any,
      direction: .outgoing, action: .deny, priority: .normal)
    return FlowRuleChange(
      rule: NewRule(definition: definition),
      done: "\(facts.app) is blocked from reaching \(place).",
      blocks: true)
  }

  /// The sheet for allowing the program to the host, or nil when the row does not support it.
  public func allowDraft() -> FlowAllowDraft? {
    guard item(.allowHost)?.isEnabled == true else { return nil }
    return FlowAllowDraft(facts)
  }

  /// What a row's record gives the actions.
  struct Facts: Equatable, Sendable {
    let app: String
    let codeID: CodeID?
    let hostname: String?
    let address: InternetAddress?
    let port: UInt16?
    let networkProtocol: NetworkProtocol?
    let isOutgoing: Bool
    /// The escaped host or address, for titles and sentences.
    let place: String?

    init(_ row: FlowColumns) {
      let record = row.record
      app = row.appName
      if case .code(let text?, _) = record.identity { codeID = CodeID(text) } else { codeID = nil }
      hostname = record.hostname.flatMap { $0.isEmpty ? nil : $0 }
      address = record.remoteAddress.flatMap {
        // The system may add a zone (`fe80::1%en0`), which the rules do not read.
        InternetAddress($0.split(separator: "%", maxSplits: 1).first ?? "")
      }
      port = record.remotePort
      networkProtocol =
        switch record.socketProtocol {
        case 6: .tcp
        case 17: .udp
        default: nil
        }
      isOutgoing = record.direction == .outbound
      place =
        hostname.map(FlowColumns.escaped) ?? address.map { FlowColumns.escaped($0.description) }
    }

    var remote: RemoteMatch? {
      if let hostname { return .host(DNSName(hostname)) }
      if let address, let range = IPRange(address.description) {
        return .ip(range)
      }
      return nil
    }

    var programProblem: String? {
      if codeID == nil { return "No code identity names this program, so no rule can." }
      if !isOutgoing { return "Only outgoing connections can be blocked or allowed here." }
      return nil
    }

    var destinationProblem: String? {
      remote == nil ? "The system gave no hostname or address that a rule can name." : nil
    }

    var protocolProblem: String? {
      networkProtocol == nil ? "The rules cannot describe this connection's protocol." : nil
    }
  }
}

/// A rule the app asks the extension to add for the person, with the words for when it was made.
public struct FlowRuleChange: Hashable, Sendable {
  public let rule: NewRule
  /// What came of it when it was applied, in the app's words.
  public let done: String
  /// Whether the rule only takes traffic away. The extension decides this too; the app uses it
  /// only to word a refusal.
  public let blocks: Bool
  /// The reason the system shows when it asks the owner to confirm, or nil when none is asked.
  public let presenceReason: String?

  init(rule: NewRule, done: String, blocks: Bool, presenceReason: String? = nil) {
    self.rule = rule
    self.done = done
    self.blocks = blocks
    self.presenceReason = presenceReason
  }
}

/// The sheet behind "Allow <host> for <App>…": the alert's choices, built from the row, with the
/// sentence the person confirms and whether the owner must be present.
public struct FlowAllowDraft: Equatable, Sendable {
  public private(set) var selection: AlertSelection
  private let app: String
  private let codeID: CodeID
  private let attempt: ConnectionAttempt

  /// How long it may last: no `once`, since there is no connection waiting to let through.
  public var durations: [AlertDuration] { selection.choices.durations.filter { $0 != .once } }
  public var servers: [AlertServer] { selection.choices.servers }
  public var ports: [AlertPort] { selection.choices.ports }

  init?(_ facts: FlowActions.Facts) {
    guard let codeID = facts.codeID, let networkProtocol = facts.networkProtocol else {
      return nil
    }
    self.codeID = codeID
    app = facts.app
    // The record keeps no owner; the narrowest, the person's own, as Explain asks.
    attempt = ConnectionAttempt(
      process: ProcessIdentity(codeID: codeID, path: nil), owner: .me,
      remoteHostname: facts.hostname, remoteAddress: facts.address, port: facts.port,
      protocol: networkProtocol, direction: .outgoing)
    let alert = ConnectionAlert(
      id: UUID(), openedAt: Date(timeIntervalSince1970: 0), codeID: codeID,
      hostname: facts.hostname, address: facts.address, port: facts.port,
      protocol: networkProtocol, direction: .outgoing, owner: .me)
    var selection = AlertSelection(AlertChoices(AlertCard(alert)))
    selection.set(verdict: .allow)
    selection.set(duration: AlertChoices.hour)
    self.selection = selection
  }

  public mutating func set(server: AlertServer) { selection.set(server: server) }
  public mutating func set(port: AlertPort) { selection.set(port: port) }
  public mutating func set(duration: AlertDuration) {
    if duration != .once { selection.set(duration: duration) }
  }

  public func label(_ server: AlertServer) -> String {
    AlertWords.server(server, choices: selection.choices)
  }

  public func label(_ port: AlertPort) -> String {
    switch port {
    case .thisPort: attempt.port.map { "This port: \($0)" } ?? "This port"
    case .anyPort: "Any port"
    }
  }

  public func label(_ duration: AlertDuration) -> String { AlertWords.duration(duration) }

  /// Whether sending waits for the owner's Touch ID or password.
  public var needsPresence: Bool { selection.needsPresence }

  /// "<App> may reach api.example.com:443 for 1 hour".
  public var sentence: String {
    let choices = selection.choices
    let choice = selection.choice
    var place: String
    switch choice.server {
    case .thisHost: place = choices.host ?? "this host"
    case .wholeDomain: place = choices.domain.map { "\($0) and its subdomains" } ?? "this domain"
    case .anyServer: place = "any server"
    }
    if choice.port == .thisPort, let port = attempt.port {
      if choice.server == .thisHost {
        place = place.contains(":") ? "[\(place)]:\(port)" : "\(place):\(port)"
      } else {
        place += " on port \(port)"
      }
    } else {
      place += " on any port"
    }
    return "\(app) may reach \(place) \(Self.lasting(choice.duration))"
  }

  /// The rule it makes at `now`, or nil when the choices make none.
  public func change(at now: Date) -> FlowRuleChange? {
    guard let made = try? selection.choice.rule(for: attempt, at: now) else { return nil }
    return FlowRuleChange(
      rule: NewRule(definition: made.definition, lifetime: made.lifetime),
      done: sentence + ".", blocks: false,
      presenceReason: needsPresence ? "allow: \(sentence)" : nil)
  }

  static func lasting(_ duration: AlertDuration) -> String {
    switch duration {
    case .once: "this once"
    case .hours(let hours): "for \(hours == 1 ? "1 hour" : "\(hours) hours")"
    case .untilQuit: "until it quits"
    case .untilLogout: "until you log out"
    case .always: "for ever"
    }
  }
}

/// Copying rows as text: only what the table shows, which is escaped already.
public enum FlowCopy {
  /// The destination of each row that has one, a line each.
  public static func destinations(_ rows: [FlowColumns]) -> String {
    rows.filter { !$0.host.isEmpty }.map(\.destination).joined(separator: "\n")
  }

  /// Each row as one line: time, app, destination, connection, verdict and rule, tab-separated.
  public static func text(_ rows: [FlowColumns]) -> String {
    rows.map { row in
      [
        row.time.formatted(.iso8601), row.appName, row.destination, row.connection, row.verdict,
        row.rule,
      ].joined(separator: "\t")
    }.joined(separator: "\n")
  }
}

/// What came of a flow action, for the strip under the table: what was made and the way back.
public struct FlowActionNotice: Hashable, Sendable {
  public let succeeded: Bool
  public let message: String
  /// How to take the rule away again; nil unless a rule was applied.
  public let undo: RuleUndo?
}

/// The rule that was made, as far as taking it away again needs.
public struct RuleUndo: Hashable, Sendable {
  public let id: UUID
  public let revision: Int
}

extension ControlSession {
  /// Makes `change`: one call, `addRule`, after the owner's confirmation when it needs one
  /// (`confirm` must fail closed). The extension's gate decides; this words its answer.
  public func make(
    _ change: FlowRuleChange, confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> FlowActionNotice {
    if let reason = change.presenceReason, await !confirm(reason) {
      return FlowActionNotice(
        succeeded: false,
        message: "Not made: the system did not confirm it is you, so nothing was sent.",
        undo: nil)
    }
    let rule = change.rule
    switch await call({ client in
      try await client.addRule(rule, rationale: "Made from the Activity page.")
    }) {
    case .success(let outcome) where outcome.status == .known(.applied):
      let undo = outcome.rule.map { RuleUndo(id: $0.id, revision: $0.revision) }
      return FlowActionNotice(succeeded: true, message: change.done, undo: undo)
    case .success(let outcome) where outcome.status == .known(.proposed):
      return FlowActionNotice(
        succeeded: false,
        message:
          "Not made yet: the extension filed it as a proposal. Approve it under Requests.",
        undo: nil)
    case .success:
      return FlowActionNotice(
        succeeded: false,
        message: "The extension did not make it at once; the status shows where things stand.",
        undo: nil)
    case .failure(let error):
      return FlowActionNotice(
        succeeded: false, message: "Not made. " + ControlErrorText.sentence(error), undo: nil)
    }
  }

  /// Takes a rule made from Activity away again: one call, `removeRule`, at the revision it was
  /// made at, so a rule changed since is left alone.
  public func undo(_ undo: RuleUndo) async -> FlowActionNotice {
    switch await call({ client in
      try await client.removeRule(
        id: undo.id, ifRevision: undo.revision, rationale: "Undone from the Activity page.")
    }) {
    case .success(let outcome) where outcome.status == .known(.applied):
      return FlowActionNotice(succeeded: true, message: "Undone: the rule is removed.", undo: nil)
    case .success:
      return FlowActionNotice(
        succeeded: false,
        message: "The extension did not remove it at once; see Rules.", undo: nil)
    case .failure(let error):
      return FlowActionNotice(
        succeeded: false, message: "Not undone. " + ControlErrorText.sentence(error), undo: nil)
    }
  }
}
