import ControlAPI
import Foundation
import TinyBouncerCore

/// The rules the Rules tab lists: the person's own, read only, and below them the built-in rules
/// that ship with the product, each with a switch.
///
/// A built-in rule is never counted as the person's own: `yours` and the rule count the menu-bar
/// item shows leave them out.
public struct RuleList: Hashable, Sendable {
  public let yours: [RuleColumns]
  public let builtIn: [BuiltInGroup]

  /// Splits what `listRules` answered by origin; built-in rules are grouped by `BuiltInCatalog`.
  public init(_ rules: [Rule]) {
    yours = rules.filter { $0.origin != .builtIn }.map(RuleColumns.init)
    builtIn = BuiltInCatalog.groups(of: rules.filter { $0.origin == .builtIn }.map(BuiltInRow.init))
  }

  /// How many rules the person has made, imported or been given by an agent or an alert.
  public var count: Int { yours.count }

  /// Nothing to list in either section.
  public var isEmpty: Bool { yours.isEmpty && builtIn.isEmpty }
}

/// Built-in rules under one heading of the Rules tab.
public struct BuiltInGroup: Identifiable, Hashable, Sendable {
  public let title: String
  public let rows: [BuiltInRow]
  public var id: String { title }
}

/// A built-in rule as one row of the "Built in" section: one plain sentence and a switch.
public struct BuiltInRow: Identifiable, Hashable, Sendable {
  public let id: UUID
  /// The revision the switch names, so a rule switched meanwhile is a conflict and not a guess.
  public let revision: Int
  /// What the rule keeps working, in one sentence: the app's own wording for the rule when the
  /// catalog has it, else the service's notes, escaped and capped.
  public let sentence: String
  public let isOn: Bool
  /// The rule's own columns, for the detail line under the sentence.
  public let columns: RuleColumns

  public init(_ rule: Rule) {
    id = rule.id
    revision = rule.revision
    sentence =
      BuiltInCatalog.entries[rule.id]?.sentence
      ?? shown(rule.notes, limit: RuleWords.notesLimit)
    isOn = rule.enabled
    columns = RuleColumns(rule)
  }

  /// "On" or "Off", as the switch is labelled.
  public var state: String { isOn ? "On" : "Off" }

  /// The change that sets the switch to `on`: the one thing a person can do to a built-in rule.
  /// Switching off tightens, so the service makes it without the owner's confirmation; the view
  /// still asks for a sentence (`BuiltInWords.confirmOff`) first. Switching on widens, so it goes
  /// the way every widening change goes: a dry run, then the owner's Touch ID or password.
  public func switching(on: Bool) -> PersonChange {
    .switchBuiltIn(id: id, revision: revision, on: on, sentence: sentence)
  }
}

/// What the app says of each built-in rule, by id: the group it sits under and one plain sentence.
/// The ids are the service's constants (`BuiltInRules`), which never change between releases.
///
/// Groups are not on the wire, so the app keeps them. A rule the table does not know, such as one
/// a newer release ships, is listed under "Other" with the service's notes as its sentence.
public enum BuiltInCatalog {
  public struct Entry: Hashable, Sendable {
    public let group: String
    public let sentence: String

    public init(group: String, sentence: String) {
      self.group = group
      self.sentence = sentence
    }
  }

  /// The headings in the order the tab shows them; a group that no rule belongs to is not shown.
  public static let groupOrder: [String] = [
    "Name lookups", "Network address", "This Mac", "Local network devices", "Clock",
    "Certificate checks", "Software updates", "Push notifications",
  ]

  /// One entry for each rule of the service's table (`BuiltInRules.shipped`), keyed by the same
  /// constant id (`BuiltInID`, which this module cannot import), with the group from `groupOrder`
  /// and a sentence a person understands without knowing what a daemon is. A rule the table splits
  /// in two (by protocol, address or program) has two entries with the same sentence.
  public static let entries: [UUID: Entry] = {
    func id(_ number: Int) -> UUID {
      UUID(uuidString: String(format: "5C0B7A10-0000-4000-8000-%012d", number))!
    }
    let lookups = Entry(
      group: "Name lookups",
      sentence:
        "DNS lookups, which every app needs. Note: a program could also use DNS to send data out.")
    let inside = Entry(group: "This Mac", sentence: "Connections that stay inside this Mac.")
    let devices = Entry(
      group: "Local network devices",
      sentence: "Finding printers, speakers and other devices on the local network.")
    let updates = Entry(group: "Software updates", sentence: "macOS updates and system assets.")
    return [
      id(1): lookups, id(2): lookups,
      id(3): Entry(
        group: "Network address", sentence: "Getting a network address from the router."),
      id(4): inside, id(5): inside,
      id(6): devices, id(7): devices,
      id(8): Entry(group: "Clock", sentence: "Keeping the clock right."),
      id(9): Entry(
        group: "Certificate checks",
        sentence: "Checking that websites' certificates have not been revoked."),
      id(10): updates, id(11): updates,
      id(12): Entry(
        group: "Push notifications",
        sentence: "Apple's push notifications for apps and Messages."),
    ]
  }()

  /// The heading of a rule the table does not know.
  public static let otherGroup = "Other"

  static func groups(of rows: [BuiltInRow]) -> [BuiltInGroup] {
    func group(_ row: BuiltInRow) -> String { entries[row.id]?.group ?? otherGroup }
    let titles = groupOrder + [otherGroup]
    return titles.compactMap { title in
      let rows = rows.filter { group($0) == title }
      return rows.isEmpty ? nil : BuiltInGroup(title: title, rows: rows)
    }
  }
}

/// How the app words the "Built in" section.
public enum BuiltInWords {
  public static let title = "Built in"

  /// What the section is, under its heading.
  public static let explainer =
    "These rules ship with Tiny Bouncer to keep macOS working. They rank above your own rules, so "
    + "a rule of yours cannot override them. You can switch one off or on; you cannot change or "
    + "remove it."

  /// What the section says when the service lists none.
  public static let none = "This release has no built-in rules."

  /// What the tab says above the person's own rules.
  public static let yoursTitle = "Your rules"

  /// The question asked before a rule is switched off.
  public static func confirmOff(_ row: BuiltInRow) -> String {
    let sentence = row.sentence.hasSuffix(".") ? String(row.sentence.dropLast()) : row.sentence
    return "Switch off the rule that \(sentence.lowercasedFirst)?"
  }

  /// What switching off can cost, under the question.
  public static let offConsequence =
    "Part of macOS may lose its network access until you switch it on again."

  /// The button that confirms switching off.
  public static let offButton = "Switch off"

  /// What the system shows, after "“Tiny Bouncer” is trying to", when switching on needs the
  /// owner.
  static func onReason(_ sentence: String) -> String {
    "switch on a built-in rule, which may let more traffic through: \(sentence)"
  }
}

extension String {
  /// The first character in lower case, for a sentence that continues another.
  fileprivate var lowercasedFirst: String {
    guard let first else { return self }
    return first.lowercased() + dropFirst()
  }
}
