import ControlAPI
import Foundation
import TinyBouncerCore
import UntrustedText

/// One labelled value the app shows: the label in the app's own words, the value escaped with
/// `TerminalText` and capped, because it may be text a caller chose, such as a path, a hostname,
/// a note or a claimed name. The app shows `value` apart from its own wording, so nothing in it can
/// read as a sentence, heading or button of the app.
public struct DetailField: Hashable, Sendable {
  public let label: String
  public let value: String

  /// `value` is escaped here; `label` must be the app's own words.
  init(_ label: String, _ value: String, limit: Int = TerminalText.cellLimit) {
    self.label = label
    self.value = shown(value, limit: limit)
  }

  /// `field`'s value, escaped already, under another label in the app's words.
  init(_ label: String, sameValueAs field: DetailField) {
    self.label = label
    value = field.value
  }
}

/// `text` with every control, format and line-separator character spelled out, cut off after
/// `limit` Unicode scalars: safe to show, and never longer than the app has room for.
func shown(_ text: String, limit: Int = TerminalText.cellLimit) -> String {
  TerminalText.sanitized(text, limit: limit)
}

/// How the app words a rule and its parts: the same for the rule list and a change in a
/// proposal, so a person reads a rule the same way everywhere.
public enum RuleWords {
  /// The most Unicode scalars of a rule's notes the app shows.
  public static let notesLimit = 200
  /// The most Unicode scalars of a value that says what a rule acts on, a program, a remote or a
  /// signature, the app shows: enough for any real path (1,024 bytes) or hostname (253), escapes
  /// included, so the part that decides, often the end, is never cut from a person's sight.
  public static let identifyingLimit = 1_100

  /// What a rule does, in a few of the app's words, such as "Allow" or "Ask".
  public static func action(_ action: RuleAction) -> String {
    switch action {
    case .allow: "Allow"
    case .deny: "Deny"
    case .ask: "Ask"
    }
  }

  /// Every field of `definition` that decides traffic, as labelled values.
  public static func fields(_ definition: RuleDefinition) -> [DetailField] {
    var fields = [
      DetailField("Action", action(definition.action)),
      DetailField("Program", process(definition.process), limit: identifyingLimit),
    ]
    if let via = definition.via {
      fields.append(DetailField("Through", process(via), limit: identifyingLimit))
    }
    fields += [
      DetailField("Owner", owner(definition.owner)),
      DetailField("Remote", remote(definition.remote), limit: identifyingLimit),
      DetailField("Traffic", traffic(definition)),
    ]
    if definition.priority == .high { fields.append(DetailField("Priority", "high")) }
    return fields
  }

  /// A new rule's fields: its definition, then how long it lasts, whether it is on, and its notes.
  public static func fields(_ rule: NewRule) -> [DetailField] {
    fields(rule.definition)
      + extras(lifetime: rule.lifetime, enabled: rule.enabled, notes: rule.notes)
  }

  /// A rule's fields, as `fields(_:)` of a new rule gives them.
  public static func fields(_ rule: Rule) -> [DetailField] {
    fields(rule.definition)
      + extras(lifetime: rule.lifetime, enabled: rule.enabled, notes: rule.notes)
  }

  static func extras(lifetime: RuleLifetime, enabled: Bool, notes: String) -> [DetailField] {
    var fields = [DetailField("Lasts", self.lifetime(lifetime))]
    if !enabled { fields.append(DetailField("State", "off")) }
    if !notes.isEmpty { fields.append(DetailField("Notes", notes, limit: notesLimit)) }
    return fields
  }

  static func process(_ process: ProcessMatch) -> String {
    switch process {
    case .any: "any program"
    case .codeID(let codeID): codeID.text
    case .path(let path): path
    }
  }

  static func owner(_ owner: OwnerMatch) -> String {
    switch owner {
    case .me: "you"
    case .system: "the system"
    case .anyone: "anyone"
    }
  }

  /// The app's words come first, so cutting a long value never drops what kind of match it is.
  static func remote(_ remote: RemoteMatch) -> String {
    switch remote {
    case .any: "anywhere"
    case .localNetwork: "the local network"
    case .host(let host): host.text
    case .domain(let domain): "domain and subdomains: \(domain.text)"
    case .ip(let range): range.description
    }
  }

  static func traffic(_ definition: RuleDefinition) -> String {
    let proto =
      definition.protocol == .any ? "any protocol" : definition.protocol.rawValue.uppercased()
    let direction =
      switch definition.direction {
      case .outgoing: "outgoing"
      case .incoming: "incoming"
      case .both: "both ways"
      }
    let ports =
      definition.ports.ranges.map { "port " + $0.map(\.description).joined(separator: ", ") }
      ?? "any port"
    return "\(proto), \(direction), \(ports)"
  }

  static func lifetime(_ lifetime: RuleLifetime) -> String {
    switch lifetime {
    case .forever: "until removed"
    case .untilQuit: "until the program quits"
    case .untilLogout: "until you log out"
    case .until(let date): "until \(date.formatted(.iso8601))"
    }
  }
}
