import Foundation

/// A firewall rule: which connections it covers and what to do with them.
///
/// A rule covers a connection when every criterion matches: `process`, `via`, `owner`, `remote`,
/// `ports`, `protocol` and `direction`. Only rules that are `enabled` and `approved` take part in a
/// decision; when several cover a connection, precedence picks the winner (see `Decision`).
///
/// Its JSON encoding is the `.tinybouncer-rules` file format. Optional properties are left out of
/// the file when nil, and dates are ISO 8601 UTC strings with second precision.
public struct Rule: Identifiable, Hashable, Sendable, Codable {
  public var id: UUID
  /// The app the rule is about.
  public var process: ProcessMatch
  /// A helper process acting for `process`, such as a shared networking daemon. A rule without
  /// one covers the app whether or not a helper acts for it.
  public var via: ProcessMatch?
  public var owner: OwnerMatch
  public var remote: RemoteMatch
  public var ports: PortMatch
  public var `protocol`: ProtocolMatch
  public var direction: DirectionMatch
  public var action: RuleAction
  public var priority: RulePriority
  /// An `until` date is cut to whole seconds, as the rules file stores it.
  public var lifetime: RuleLifetime {
    didSet { lifetime = lifetime.wholeSeconds }
  }
  /// The profile the rule belongs to; nil for rules that apply in every profile.
  public var profile: String?
  /// Switched off by the user; kept but ignored.
  public var enabled: Bool
  /// Accepted by the user. Rules proposed by an agent or an import wait unapproved and are ignored.
  public var approved: Bool
  public var origin: RuleOrigin
  public var notes: String
  /// Who or what created the rule, such as a user name or an agent's name.
  public var createdBy: String
  /// Cut to whole seconds, as the rules file stores it.
  public var createdAt: Date {
    get { storedCreatedAt.date }
    set { storedCreatedAt = RulesFileDate(newValue) }
  }
  private var storedCreatedAt: RulesFileDate

  private enum CodingKeys: String, CodingKey, CaseIterable {
    case id, process, via, owner, remote, ports, `protocol`, direction, action, priority, lifetime
    case profile, enabled, approved, origin, notes, createdBy
    case storedCreatedAt = "createdAt"
  }

  public init(
    id: UUID,
    process: ProcessMatch,
    via: ProcessMatch? = nil,
    owner: OwnerMatch,
    remote: RemoteMatch,
    ports: PortMatch,
    protocol: ProtocolMatch,
    direction: DirectionMatch,
    action: RuleAction,
    priority: RulePriority,
    lifetime: RuleLifetime,
    profile: String? = nil,
    enabled: Bool,
    approved: Bool,
    origin: RuleOrigin,
    notes: String = "",
    createdBy: String,
    createdAt: Date
  ) {
    self.id = id
    self.process = process
    self.via = via
    self.owner = owner
    self.remote = remote
    self.ports = ports
    self.protocol = `protocol`
    self.direction = direction
    self.action = action
    self.priority = priority
    self.lifetime = lifetime.wholeSeconds
    self.profile = profile
    self.enabled = enabled
    self.approved = approved
    self.origin = origin
    self.notes = notes
    self.createdBy = createdBy
    self.storedCreatedAt = RulesFileDate(createdAt)
  }

  /// Written out only to refuse unknown keys: a misspelled `via` or `profile` would otherwise be
  /// skipped and leave the rule broader than its author meant.
  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let values = try decoder.container(keyedBy: CodingKeys.self)
    id = try values.decode(UUID.self, forKey: .id)
    process = try values.decode(ProcessMatch.self, forKey: .process)
    via = try values.decodeIfPresent(ProcessMatch.self, forKey: .via)
    owner = try values.decode(OwnerMatch.self, forKey: .owner)
    remote = try values.decode(RemoteMatch.self, forKey: .remote)
    ports = try values.decode(PortMatch.self, forKey: .ports)
    self.protocol = try values.decode(ProtocolMatch.self, forKey: .protocol)
    direction = try values.decode(DirectionMatch.self, forKey: .direction)
    action = try values.decode(RuleAction.self, forKey: .action)
    priority = try values.decode(RulePriority.self, forKey: .priority)
    lifetime = try values.decode(RuleLifetime.self, forKey: .lifetime)
    profile = try values.decodeIfPresent(String.self, forKey: .profile)
    enabled = try values.decode(Bool.self, forKey: .enabled)
    approved = try values.decode(Bool.self, forKey: .approved)
    origin = try values.decode(RuleOrigin.self, forKey: .origin)
    notes = try values.decode(String.self, forKey: .notes)
    createdBy = try values.decode(String.self, forKey: .createdBy)
    storedCreatedAt = try values.decode(RulesFileDate.self, forKey: .storedCreatedAt)
  }
}

/// How strongly a rule claims its connections. A `high` rule beats every `normal` one, however
/// specific.
public enum RulePriority: String, Hashable, Sendable, Codable, CaseIterable {
  case normal
  case high
}

/// How long a rule lasts: one connection (`once`), until the app quits, until the user logs out,
/// until a date, or `forever`.
///
/// In the rules file: `"once"`, `"untilQuit"`, `"untilLogout"`, `"forever"` or
/// `{"until": "2027-01-01T00:00:00Z"}`.
public enum RuleLifetime: Hashable, Sendable {
  case once
  case untilQuit
  case untilLogout
  /// The rules file keeps whole seconds. A `Rule` drops the fraction when it stores the lifetime;
  /// a value held on its own keeps it until then.
  case until(Date)
  case forever
}

extension RuleLifetime {
  var wholeSeconds: RuleLifetime {
    guard case .until(let date) = self else { return self }
    return .until(date.wholeSeconds)
  }
}

extension RuleLifetime: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case until
  }

  public init(from decoder: any Decoder) throws {
    switch try WordOrTagged<CodingKeys>(from: decoder) {
    case .word("once"): self = .once
    case .word("untilQuit"): self = .untilQuit
    case .word("untilLogout"): self = .untilLogout
    case .word("forever"): self = .forever
    case .word(let word): throw DecodingError.unknownWord(word, in: decoder)
    case .tagged(.until, let values):
      let text = try values.decode(String.self, forKey: .until)
      guard let date = Date(rulesFileText: text) else {
        throw DecodingError.dataCorruptedError(
          forKey: .until, in: values, debugDescription: "Not an ISO 8601 date: \(text)")
      }
      self = .until(date)
    }
  }

  public func encode(to encoder: any Encoder) throws {
    let word: String
    switch self {
    case .once: word = "once"
    case .untilQuit: word = "untilQuit"
    case .untilLogout: word = "untilLogout"
    case .forever: word = "forever"
    case .until(let date):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(date.rulesFileText, forKey: .until)
      return
    }
    var container = encoder.singleValueContainer()
    try container.encode(word)
  }
}

/// Where a rule came from: made by the `user`, answered from an `alert`, proposed by an `agent`,
/// read from an `import`ed rules file, or generated from a `blocklist`.
public enum RuleOrigin: String, Hashable, Sendable, Codable, CaseIterable {
  case user
  case alert
  case agent
  case `import`
  case blocklist
}
