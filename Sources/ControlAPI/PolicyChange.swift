import Foundation
import TinyBouncerCore

/// A rule a caller asks the service to add: its definition and what the caller may choose about
/// it. The service decides the rest of the record: id, revision, origin, author and date.
public struct NewRule: Hashable, Sendable {
  /// The most Unicode scalars `notes` may hold in a request.
  public static let maximumNotesLength = 1000

  public var definition: RuleDefinition
  /// An `until` date is cut to whole seconds, as JSON stores it.
  public var lifetime: RuleLifetime {
    didSet { lifetime = lifetime.wholeSeconds }
  }
  public var enabled: Bool
  public var notes: String

  public init(
    definition: RuleDefinition, lifetime: RuleLifetime = .forever, enabled: Bool = true,
    notes: String = ""
  ) {
    self.definition = definition
    self.lifetime = lifetime.wholeSeconds
    self.enabled = enabled
    self.notes = notes
  }
}

extension NewRule {
  /// The keys of a new rule, which sit next to the `call` of a request and the `kind` of a change.
  package enum CodingKeys: String, CodingKey, CaseIterable {
    case definition, lifetime, enabled, notes
  }

  /// Reads a new rule from the keys of `container`; a key left out takes its default, an explicit
  /// `null` is refused.
  init<Key: CodingKey>(from container: KeyedDecodingContainer<Key>, keys: (CodingKeys) -> Key)
    throws
  {
    self.init(
      definition: try container.decode(RuleDefinition.self, forKey: keys(.definition)),
      lifetime: try container.decodeUnlessAbsent(RuleLifetime.self, forKey: keys(.lifetime))
        ?? .forever,
      enabled: try container.decodeUnlessAbsent(Bool.self, forKey: keys(.enabled)) ?? true,
      notes: try container.decodeUnlessAbsent(String.self, forKey: keys(.notes)) ?? "")
  }

  /// Writes every key, defaults included.
  func encode<Key: CodingKey>(
    to container: inout KeyedEncodingContainer<Key>, keys: (CodingKeys) -> Key
  )
    throws
  {
    try container.encode(definition, forKey: keys(.definition))
    try container.encode(lifetime, forKey: keys(.lifetime))
    try container.encode(enabled, forKey: keys(.enabled))
    try container.encode(notes, forKey: keys(.notes))
  }
}

/// What an update sets on a rule: each field that is not nil replaces the rule's. `definition`
/// replaces the whole definition; there is no way to change one criterion alone.
///
/// On the wire: an object with only the keys that are set, closed like every request. Notes are
/// capped as in `NewRule`. A rule's profile cannot be set yet.
public struct RuleUpdate: Hashable, Sendable {
  public var definition: RuleDefinition?
  /// An `until` date is cut to whole seconds, as JSON stores it.
  public var lifetime: RuleLifetime? {
    didSet { lifetime = lifetime?.wholeSeconds }
  }
  public var enabled: Bool?
  public var notes: String?

  public init(
    definition: RuleDefinition? = nil, lifetime: RuleLifetime? = nil, enabled: Bool? = nil,
    notes: String? = nil
  ) {
    self.definition = definition
    self.lifetime = lifetime?.wholeSeconds
    self.enabled = enabled
    self.notes = notes
  }

  /// Whether it sets nothing at all.
  public var isEmpty: Bool {
    definition == nil && lifetime == nil && enabled == nil && notes == nil
  }

  /// `rule` with every field this sets replaced, and nothing else changed, its revision included.
  package func applied(to rule: Rule) -> Rule {
    var updated = rule
    if let definition { updated.definition = definition }
    if let lifetime { updated.lifetime = lifetime }
    if let enabled { updated.enabled = enabled }
    if let notes { updated.notes = notes }
    return updated
  }
}

extension RuleUpdate: Codable {
  /// Visible to the package so the schema module lists the same keys.
  package enum CodingKeys: String, CodingKey, CaseIterable {
    case definition, lifetime, enabled, notes
  }

  /// Refuses keys it does not know and `null`: leaving a key out is the only way to leave a field
  /// as it is.
  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      definition: try container.decodeUnlessAbsent(RuleDefinition.self, forKey: .definition),
      lifetime: try container.decodeUnlessAbsent(RuleLifetime.self, forKey: .lifetime),
      enabled: try container.decodeUnlessAbsent(Bool.self, forKey: .enabled),
      notes: try container.decodeUnlessAbsent(String.self, forKey: .notes))
  }

  /// Writes only the keys that are set.
  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(definition, forKey: .definition)
    try container.encodeIfPresent(lifetime, forKey: .lifetime)
    try container.encodeIfPresent(enabled, forKey: .enabled)
    try container.encodeIfPresent(notes, forKey: .notes)
  }
}

/// One change to the policy, as a request asks for it and as a proposal holds it.
///
/// On the wire: an object whose `kind` names the change, next to its parameters, such as
/// `{"kind": "addRule", "definition": {…}, "lifetime": "forever", "enabled": true, "notes": ""}`,
/// `{"kind": "removeRule", "id": "…", "ifRevision": 3}`, `{"kind": "setMode", "mode": "alert"}`,
/// `{"kind": "pauseFilter", "minutes": 30}`, `{"kind": "resumeFilter"}` or
/// `{"kind": "setAgentAccess", "agentAccess": "off"}` or
/// `{"kind": "setAgentNarrowAllow", "agentNarrowAllow": "on"}`. Every key is written; the `set` of
/// an update holds exactly the keys the caller set. Closed like a
/// rule definition: a change with a key or value a client does not know is read as unknown as a
/// whole, never as a smaller change than the one proposed.
public enum PolicyChange: Hashable, Sendable {
  case addRule(NewRule)
  /// Removes the rule `id`, only while its `revision` is still `ifRevision`: nobody removes a rule
  /// they have not seen as it is.
  case removeRule(id: UUID, ifRevision: Int)
  /// Sets what `set` names on the rule `id`, only while its `revision` is still `ifRevision`, and
  /// raises the revision by one.
  case updateRule(id: UUID, ifRevision: Int, set: RuleUpdate)
  /// Sets the mode: what happens to a connection no rule covers, and to one an `ask` rule covers.
  case setMode(OperationMode)
  /// Pauses filtering for `minutes` from the moment the change is made, which for a proposal is
  /// when a person approves it.
  case pauseFilter(minutes: Int)
  /// Ends a pause.
  case resumeFilter
  /// Turns agent access on or off: whether the MCP server may use the Control API at all.
  case setAgentAccess(AgentAccess)
  /// Turns on or off that an agent may allow narrowly without a person: see `AgentNarrowAllow`.
  case setAgentNarrowAllow(AgentNarrowAllow)

  /// The longest pause, in minutes: a day.
  public static let maximumPauseMinutes = 24 * 60

  /// The name of each kind of change. Visible to the package so the schema module builds one
  /// branch per kind.
  package enum Kind: String, CaseIterable, Sendable {
    case addRule
    case removeRule
    case updateRule
    case setMode
    case pauseFilter
    case resumeFilter
    case setAgentAccess
    case setAgentNarrowAllow
  }

  package var kind: Kind {
    switch self {
    case .addRule: .addRule
    case .removeRule: .removeRule
    case .updateRule: .updateRule
    case .setMode: .setMode
    case .pauseFilter: .pauseFilter
    case .resumeFilter: .resumeFilter
    case .setAgentAccess: .setAgentAccess
    case .setAgentNarrowAllow: .setAgentNarrowAllow
    }
  }

  /// The rule an existing-rule change acts on; nil for a change that makes a new rule or does not
  /// act on a rule.
  package var ruleID: UUID? {
    switch self {
    case .addRule, .setMode, .pauseFilter, .resumeFilter, .setAgentAccess, .setAgentNarrowAllow:
      nil
    case .removeRule(let id, _), .updateRule(let id, _, _): id
    }
  }
}

extension PolicyChange: ExtensibleValue {
  /// Every value: a newer service may propose kinds of change of any shape, and a change this
  /// version cannot read is kept whole rather than shown in part.
  public static func allowsUnknown(_ value: JSONValue) -> Bool { true }
}

extension PolicyChange: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case kind, definition, lifetime, enabled, notes, id, ifRevision, set, mode, minutes
    case agentAccess, agentNarrowAllow
  }

  private static func key(_ key: NewRule.CodingKeys) -> CodingKeys {
    switch key {
    case .definition: .definition
    case .lifetime: .lifetime
    case .enabled: .enabled
    case .notes: .notes
    }
  }

  /// The keys each kind writes, besides `kind`; every one of them is required.
  private static func keys(of kind: Kind) -> [CodingKeys] {
    switch kind {
    case .addRule: NewRule.CodingKeys.allCases.map(key)
    case .removeRule: [.id, .ifRevision]
    case .updateRule: [.id, .ifRevision, .set]
    case .setMode: [.mode]
    case .pauseFilter: [.minutes]
    case .resumeFilter: []
    case .setAgentAccess: [.agentAccess]
    case .setAgentNarrowAllow: [.agentNarrowAllow]
    }
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let name = try container.decode(String.self, forKey: .kind)
    guard let kind = Kind(rawValue: name) else {
      throw DecodingError.dataCorruptedError(
        forKey: .kind, in: container, debugDescription: "Unknown kind of change: \(name)")
    }
    // Each kind refuses the keys of every other: a removal that also names a definition is not
    // one this version wrote.
    try decoder.refuseKeys(except: [CodingKeys.kind] + Self.keys(of: kind))
    // The service writes every key, so a change that lacks one is not one it wrote.
    for key in Self.keys(of: kind) where !container.contains(key) {
      throw DecodingError.keyNotFound(
        key, .init(codingPath: decoder.codingPath, debugDescription: "Missing"))
    }
    switch kind {
    case .addRule:
      self = .addRule(try NewRule(from: container, keys: Self.key))
    case .removeRule:
      self = .removeRule(
        id: try container.decode(UUID.self, forKey: .id),
        ifRevision: try container.decode(Int.self, forKey: .ifRevision))
    case .updateRule:
      self = .updateRule(
        id: try container.decode(UUID.self, forKey: .id),
        ifRevision: try container.decode(Int.self, forKey: .ifRevision),
        set: try container.decode(RuleUpdate.self, forKey: .set))
    case .setMode:
      self = .setMode(try container.decode(OperationMode.self, forKey: .mode))
    case .pauseFilter:
      // Bounded as the schema bounds it: the service files no other pause.
      let minutes = try container.decode(Int.self, forKey: .minutes)
      guard (1...Self.maximumPauseMinutes).contains(minutes) else {
        throw DecodingError.dataCorruptedError(
          forKey: .minutes, in: container, debugDescription: "A pause out of range")
      }
      self = .pauseFilter(minutes: minutes)
    case .resumeFilter:
      self = .resumeFilter
    case .setAgentAccess:
      self = .setAgentAccess(try container.decode(AgentAccess.self, forKey: .agentAccess))
    case .setAgentNarrowAllow:
      self = .setAgentNarrowAllow(
        try container.decode(AgentNarrowAllow.self, forKey: .agentNarrowAllow))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(kind.rawValue, forKey: .kind)
    switch self {
    case .addRule(let rule): try rule.encode(to: &container, keys: Self.key)
    case .removeRule(let id, let ifRevision):
      try container.encode(id, forKey: .id)
      try container.encode(ifRevision, forKey: .ifRevision)
    case .updateRule(let id, let ifRevision, let set):
      try container.encode(id, forKey: .id)
      try container.encode(ifRevision, forKey: .ifRevision)
      try container.encode(set, forKey: .set)
    case .setMode(let mode):
      try container.encode(mode, forKey: .mode)
    case .pauseFilter(let minutes):
      try container.encode(minutes, forKey: .minutes)
    case .resumeFilter:
      break
    case .setAgentAccess(let access):
      try container.encode(access, forKey: .agentAccess)
    case .setAgentNarrowAllow(let setting):
      try container.encode(setting, forKey: .agentNarrowAllow)
    }
  }
}
