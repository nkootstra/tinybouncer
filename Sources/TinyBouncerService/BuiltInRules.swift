import ControlAPI
import Foundation
import TinyBouncerCore

/// One of the rules that ship with the product: an ordinary allow rule for traffic macOS needs to
/// keep working, such as an Apple system program reaching a fixed port.
///
/// The `id` is a constant: it never changes between releases, so the person's switch for it, and
/// every audit entry that names it, keep pointing at the same rule.
public struct BuiltInRule: Identifiable, Hashable, Sendable {
  public let id: UUID
  /// Ordinary criteria, as for any rule. Built-in rules are `allow` rules of `high` priority, so a
  /// person's `normal` rule cannot override them (see `BuiltInRules.rules`).
  public let definition: RuleDefinition
  /// One plain sentence saying what the rule keeps working. Shown as the rule's notes.
  public let notes: String

  public init(id: UUID, definition: RuleDefinition, notes: String) {
    self.id = id
    self.definition = definition
    self.notes = notes
  }
}

/// The person's switch for one built-in rule: whether it is on and how many times it was switched.
public struct BuiltInSwitch: Hashable, Sendable {
  public var enabled: Bool
  /// Raises the rule's revision, which is 1 plus this, so `ifRevision` works as for any rule.
  public var count: Int

  public init(enabled: Bool, count: Int) {
    self.enabled = enabled
    self.count = count
  }
}

/// What the store keeps of the built-in rules: the person's switches and the table version they
/// were written under. One `settings` row; see `SQLitePolicyStore`.
///
/// A rule that has no entry is on, as a rule new in a release is.
public struct BuiltInSwitches: Hashable, Sendable {
  /// The `BuiltInRules.version` of the table in force when the switches were last written. For
  /// whoever reads the file; nothing decides from it.
  public var version: Int
  public var switches: [UUID: BuiltInSwitch]

  public init(version: Int, switches: [UUID: BuiltInSwitch]) {
    self.version = version
    self.switches = switches
  }
}

extension BuiltInSwitches: Codable {
  private struct Entry: Codable {
    var id: UUID
    var enabled: Bool
    var count: Int
  }

  private enum CodingKeys: String, CodingKey {
    case version, switches
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    version = try container.decode(Int.self, forKey: .version)
    var switches: [UUID: BuiltInSwitch] = [:]
    for entry in try container.decode([Entry].self, forKey: .switches) {
      guard switches[entry.id] == nil, entry.count >= 0 else {
        throw DecodingError.dataCorruptedError(
          forKey: .switches, in: container, debugDescription: "A switch is repeated or negative")
      }
      switches[entry.id] = BuiltInSwitch(enabled: entry.enabled, count: entry.count)
    }
    self.switches = switches
  }

  /// Written in id order, so the same switches always make the same text.
  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(version, forKey: .version)
    try container.encode(
      switches.sorted { $0.key.uuidString < $1.key.uuidString }.map {
        Entry(id: $0.key, enabled: $0.value.enabled, count: $0.value.count)
      }, forKey: .switches)
  }
}

/// The built-in rules in force: a table compiled into the product and the person's switches.
///
/// Compiled in, not stored, so a macOS release that renames a daemon is fixed by an app update and
/// not a migration, and a damaged store cannot lose them: a service that cannot read its store
/// still runs every built-in rule, each on. Only the switches are stored.
///
/// A built-in rule is a `Rule` made from its table entry: origin `builtIn`, lifetime `forever`, in
/// every profile, made by `author` at `createdAt`, at revision 1 plus its switch count. They are
/// not counted against `PolicyState.maximumRules`, and no request can make, remove or rewrite
/// one: the only change is `enabled` (see `PolicyState.check`).
public struct BuiltInRules: Hashable, Sendable {
  /// What `createdBy` says of every built-in rule.
  public static let author = "Tiny Bouncer"
  /// What `createdAt` says of every built-in rule: the table ships with the product and not at a
  /// moment, so it is the start of the epoch and lists oldest first.
  public static let createdAt = Date(timeIntervalSince1970: 0)

  /// The table this release ships: `allow` rules of priority `high`, each naming Apple platform
  /// code by its code ID (`apple/<signing id>`) or any program, with a fixed remote, port and
  /// protocol, and never a host, so third-party code cannot inherit it.
  ///
  /// A rule holds one program, one remote and one protocol, so a row of the design that has two
  /// is two rules with ids that say so (`dns.udp`, `dns.tcp`); `BuiltInID` names each. Each
  /// entry needs a constant id, one test, and a bump of `version` when the table changes.
  public static let shipped = BuiltInRules(version: 1, table: BuiltInTable.entries)

  /// No built-in rules: what `PolicyState` has unless its host passes `shipped`.
  public static let none = BuiltInRules(version: 1, table: [])

  /// Raised whenever the table changes.
  public let version: Int
  public let table: [BuiltInRule]
  /// The person's switches, for ids in `table` only.
  public private(set) var switches: [UUID: BuiltInSwitch] = [:]

  /// A table of `table`, an entry whose id an earlier one has left out, every rule on.
  public init(version: Int, table: [BuiltInRule]) {
    var seen = Set<UUID>()
    self.version = version
    self.table = table.filter { seen.insert($0.id).inserted }
  }

  /// The rules, in table order, as `listRules` and the filter see them.
  public var rules: [Rule] {
    table.map(rule)
  }

  /// The rule `id`, if it is one of the table's.
  public func rule(id: UUID) -> Rule? {
    table.first { $0.id == id }.map(rule)
  }

  public func contains(_ id: UUID) -> Bool {
    table.contains { $0.id == id }
  }

  private func rule(_ entry: BuiltInRule) -> Rule {
    let state = switches[entry.id] ?? BuiltInSwitch(enabled: true, count: 0)
    return Rule(
      id: entry.id, revision: 1 + state.count, definition: entry.definition, lifetime: .forever,
      enabled: state.enabled, origin: .builtIn, notes: entry.notes, createdBy: Self.author,
      createdAt: Self.createdAt)
  }

  /// What the store keeps.
  public var stored: BuiltInSwitches {
    BuiltInSwitches(version: version, switches: switches)
  }

  /// Takes the person's switches from the store, keeping those for rules still in the table: the
  /// switch of a rule a release removed vanishes with it. `nil` puts every rule back on.
  mutating func adopt(_ stored: BuiltInSwitches?) {
    switches = (stored?.switches ?? [:]).filter { contains($0.key) }
  }

  /// Switches rule `id` on or off, counting the switch.
  mutating func setEnabled(_ enabled: Bool, of id: UUID) {
    guard contains(id) else { return }
    var state = switches[id] ?? BuiltInSwitch(enabled: true, count: 0)
    state.enabled = enabled
    state.count += 1
    switches[id] = state
  }
}
