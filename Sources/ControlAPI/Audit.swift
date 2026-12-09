import Foundation
import TinyBouncerCore

/// One write the service recorded: who did what, what came of it, and the rule as it was before
/// and after where a rule changed.
///
/// The service records every write call that reaches the gate and every change to a proposal's
/// status: a change made, filed as a proposal or refused, and a proposal approved, rejected or
/// expired. It does not record dry runs, reads, or requests refused before the gate, such as a
/// malformed one, one above the caller's role or one naming a rule that is not there.
///
/// Read tolerantly, like every answer: fields this version does not know are ignored, and a newer
/// `role`, `action` or `result` is kept as unknown. `at` is an ISO 8601 UTC string with second
/// precision.
public struct AuditEntry: Identifiable, Hashable, Sendable {
  /// The `actor` of what the service does on its own, such as expiring a proposal; such an entry
  /// has no `role`.
  public static let serviceActor = "service"

  public var id: UUID
  /// When it happened. Whole seconds.
  public var at: Date {
    get { storedAt.date }
    set { storedAt = WholeSecondDate(newValue) }
  }
  /// The name of the caller, as the host named it, or `serviceActor`.
  public var actor: String
  /// The caller's role; nil for what the service does on its own.
  public var role: Open<CallerRole>?
  public var action: Open<AuditAction>
  public var result: Open<AuditResult>
  /// The rule the write is about, where there is one.
  public var ruleID: UUID?
  /// The proposal the write filed or resolved, where there is one.
  public var proposalID: UUID?
  /// The rule before a change removed or updated it.
  public var before: Rule?
  /// The rule after a change added or updated it.
  public var after: Rule?
  private var storedAt: WholeSecondDate

  public init(
    id: UUID, at: Date, actor: String, role: CallerRole?, action: AuditAction,
    result: AuditResult, ruleID: UUID? = nil, proposalID: UUID? = nil, before: Rule? = nil,
    after: Rule? = nil
  ) {
    self.id = id
    self.storedAt = WholeSecondDate(at)
    self.actor = actor
    self.role = role.map(Open.known)
    self.action = .known(action)
    self.result = .known(result)
    self.ruleID = ruleID
    self.proposalID = proposalID
    self.before = before
    self.after = after
  }
}

extension AuditEntry: Codable {
  private enum CodingKeys: String, CodingKey {
    case id, actor, role, action, result, ruleID, proposalID, before, after
    case storedAt = "at"
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    id = try container.decode(UUID.self, forKey: .id)
    storedAt = try container.decode(WholeSecondDate.self, forKey: .storedAt)
    actor = try container.decode(String.self, forKey: .actor)
    role = try container.decodeUnlessAbsent(Open<CallerRole>.self, forKey: .role)
    action = try container.decode(Open<AuditAction>.self, forKey: .action)
    result = try container.decode(Open<AuditResult>.self, forKey: .result)
    ruleID = try container.decodeUnlessAbsent(UUID.self, forKey: .ruleID)
    proposalID = try container.decodeUnlessAbsent(UUID.self, forKey: .proposalID)
    before = try container.decodeUnlessAbsent(Rule.self, forKey: .before)
    after = try container.decodeUnlessAbsent(Rule.self, forKey: .after)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(storedAt, forKey: .storedAt)
    try container.encode(actor, forKey: .actor)
    try container.encodeIfPresent(role, forKey: .role)
    try container.encode(action, forKey: .action)
    try container.encode(result, forKey: .result)
    try container.encodeIfPresent(ruleID, forKey: .ruleID)
    try container.encodeIfPresent(proposalID, forKey: .proposalID)
    try container.encodeIfPresent(before, forKey: .before)
    try container.encodeIfPresent(after, forKey: .after)
  }
}

/// What a recorded write was. A newer service may add values; a client keeps one it does not know
/// as unknown.
public enum AuditAction: String, Hashable, Sendable, Codable, CaseIterable {
  case addRule
  case removeRule
  case updateRule
  /// A person approved a proposal: one entry for each change it made.
  case approveProposal
  /// A person rejected a proposal.
  case rejectProposal
  /// A proposal nobody approved or rejected reached its `expiresAt`.
  case expireProposal
}

/// What came of a recorded write. A newer service may add values; a client keeps one it does not
/// know as unknown.
public enum AuditResult: String, Hashable, Sendable, Codable, CaseIterable {
  /// The change was made, on its own or by approving the proposal that held it.
  case applied
  /// The change was filed as a proposal for a person.
  case proposed
  /// The write gate refused the caller.
  case refused
  /// A person rejected the proposal; nothing changed.
  case rejected
  /// Nobody approved or rejected the proposal before its `expiresAt`; nothing changed.
  case expired
}

extension AuditAction: ExtensibleValue {}
extension AuditResult: ExtensibleValue {}

/// Narrows `listAudit` to the entries that pass every criterion that is set, newest first, at
/// most `limit` of them: 100 unless set, and never more than 1,000.
public struct AuditQuery: Hashable, Sendable {
  /// How many entries `listAudit` answers with unless `limit` says otherwise.
  public static let defaultLimit = 100
  /// The most entries one `listAudit` answers with; a larger `limit` is `invalidRequest`.
  public static let maximumLimit = 1000

  /// Only entries at or after this moment. Whole seconds.
  public var since: Date? {
    get { storedSince?.date }
    set { storedSince = newValue.map(WholeSecondDate.init) }
  }
  /// Only entries whose `actor` is exactly this.
  public var actor: String?
  /// At most this many entries, from 1 to `maximumLimit`.
  public var limit: Int?
  private var storedSince: WholeSecondDate?

  public init(since: Date? = nil, actor: String? = nil, limit: Int? = nil) {
    self.storedSince = since.map(WholeSecondDate.init)
    self.actor = actor
    self.limit = limit
  }
}

extension AuditQuery: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case actor, limit
    case storedSince = "since"
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    storedSince = try container.decodeUnlessAbsent(WholeSecondDate.self, forKey: .storedSince)
    actor = try container.decodeUnlessAbsent(String.self, forKey: .actor)
    limit = try container.decodeUnlessAbsent(Int.self, forKey: .limit)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(storedSince, forKey: .storedSince)
    try container.encodeIfPresent(actor, forKey: .actor)
    try container.encodeIfPresent(limit, forKey: .limit)
  }
}
