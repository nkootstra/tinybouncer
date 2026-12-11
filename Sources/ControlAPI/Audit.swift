import Foundation
import TinyBouncerCore

/// One write the service recorded: who did what, what came of it, and the rule as it was before
/// and after where a rule changed, or the mode, the filter state or agent access before and after
/// where that changed, or for an import how many rules it added and skipped.
///
/// The service records every write call that reaches the gate and every change to a proposal's
/// status: a change made, filed as a proposal or refused, and a proposal approved, rejected or
/// expired. It does not record dry runs, reads, or requests refused before the gate, such as a
/// malformed one, one above the caller's role or one naming a rule that is not there, with one
/// exception: a caller reaching the write limit is recorded once, as `rateLimited`.
///
/// Read tolerantly, like every answer: fields this version does not know are ignored, and a newer
/// `role`, `action` or `result` is kept as unknown. `at` is an ISO 8601 UTC string with second
/// precision.
public struct AuditEntry: Identifiable, Hashable, Sendable {
  public var id: UUID
  /// When it happened. Whole seconds.
  public var at: Date {
    get { storedAt.date }
    set { storedAt = WholeSecondDate(newValue) }
  }
  /// Who did it: the caller as the host verified and observed it and what it claimed, or the
  /// service itself.
  public var actor: AuditActor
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
  /// The mode before a change of the mode was applied.
  public var beforeMode: Open<OperationMode>?
  /// The mode after a change of the mode was applied.
  public var afterMode: Open<OperationMode>?
  /// The filter state before a pause, a resume or the end of a pause.
  public var beforeFilter: Open<FilterState>?
  /// The filter state after a pause, a resume or the end of a pause.
  public var afterFilter: Open<FilterState>?
  /// Agent access before it was turned on or off.
  public var beforeAgentAccess: Open<AgentAccess>?
  /// Agent access after it was turned on or off.
  public var afterAgentAccess: Open<AgentAccess>?
  /// The setting for agents' narrow allows before it was turned on or off.
  public var beforeAgentNarrowAllow: Open<AgentNarrowAllow>?
  /// The setting for agents' narrow allows after it was turned on or off.
  public var afterAgentNarrowAllow: Open<AgentNarrowAllow>?
  /// Why the gate let the change be made, when that was not just the caller's role; nil for every
  /// other entry. Lets a client find the rules an agent made on its own.
  public var reason: Open<AuditReason>?
  /// For an import: the rules it made or filed.
  public var added: Int?
  /// For an import: the entries it left out because a rule or an earlier entry has them already.
  public var skipped: Int?
  /// For `answerAlert`: the alert, the choice and the presence the client claimed. The rule the
  /// answer made, if any, is in `ruleID` and `after`.
  public var answered: AnsweredAlert?
  private var storedAt: WholeSecondDate

  public init(
    id: UUID, at: Date, actor: AuditActor, action: AuditAction,
    result: AuditResult, ruleID: UUID? = nil, proposalID: UUID? = nil, before: Rule? = nil,
    after: Rule? = nil, beforeMode: OperationMode? = nil, afterMode: OperationMode? = nil,
    beforeFilter: FilterState? = nil, afterFilter: FilterState? = nil
  ) {
    self.id = id
    self.storedAt = WholeSecondDate(at)
    self.actor = actor
    self.action = .known(action)
    self.result = .known(result)
    self.ruleID = ruleID
    self.proposalID = proposalID
    self.before = before
    self.after = after
    self.beforeMode = beforeMode.map(Open.known)
    self.afterMode = afterMode.map(Open.known)
    self.beforeFilter = beforeFilter.map(Open.known)
    self.afterFilter = afterFilter.map(Open.known)
  }
}

extension AuditEntry: Codable {
  private enum CodingKeys: String, CodingKey {
    case id, actor, action, result, ruleID, proposalID, before, after, beforeMode, afterMode
    case beforeFilter, afterFilter, beforeAgentAccess, afterAgentAccess, added, skipped, answered
    case beforeAgentNarrowAllow, afterAgentNarrowAllow, reason
    case storedAt = "at"
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    id = try container.decode(UUID.self, forKey: .id)
    storedAt = try container.decode(WholeSecondDate.self, forKey: .storedAt)
    actor = try container.decode(AuditActor.self, forKey: .actor)
    action = try container.decode(Open<AuditAction>.self, forKey: .action)
    result = try container.decode(Open<AuditResult>.self, forKey: .result)
    ruleID = try container.decodeUnlessAbsent(UUID.self, forKey: .ruleID)
    proposalID = try container.decodeUnlessAbsent(UUID.self, forKey: .proposalID)
    before = try container.decodeUnlessAbsent(Rule.self, forKey: .before)
    after = try container.decodeUnlessAbsent(Rule.self, forKey: .after)
    beforeMode = try container.decodeUnlessAbsent(Open<OperationMode>.self, forKey: .beforeMode)
    afterMode = try container.decodeUnlessAbsent(Open<OperationMode>.self, forKey: .afterMode)
    beforeFilter = try container.decodeUnlessAbsent(Open<FilterState>.self, forKey: .beforeFilter)
    afterFilter = try container.decodeUnlessAbsent(Open<FilterState>.self, forKey: .afterFilter)
    beforeAgentAccess = try container.decodeUnlessAbsent(
      Open<AgentAccess>.self, forKey: .beforeAgentAccess)
    afterAgentAccess = try container.decodeUnlessAbsent(
      Open<AgentAccess>.self, forKey: .afterAgentAccess)
    beforeAgentNarrowAllow = try container.decodeUnlessAbsent(
      Open<AgentNarrowAllow>.self, forKey: .beforeAgentNarrowAllow)
    afterAgentNarrowAllow = try container.decodeUnlessAbsent(
      Open<AgentNarrowAllow>.self, forKey: .afterAgentNarrowAllow)
    reason = try container.decodeUnlessAbsent(Open<AuditReason>.self, forKey: .reason)
    added = try container.decodeUnlessAbsent(Int.self, forKey: .added)
    skipped = try container.decodeUnlessAbsent(Int.self, forKey: .skipped)
    answered = try container.decodeUnlessAbsent(AnsweredAlert.self, forKey: .answered)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(storedAt, forKey: .storedAt)
    try container.encode(actor, forKey: .actor)
    try container.encode(action, forKey: .action)
    try container.encode(result, forKey: .result)
    try container.encodeIfPresent(ruleID, forKey: .ruleID)
    try container.encodeIfPresent(proposalID, forKey: .proposalID)
    try container.encodeIfPresent(before, forKey: .before)
    try container.encodeIfPresent(after, forKey: .after)
    try container.encodeIfPresent(beforeMode, forKey: .beforeMode)
    try container.encodeIfPresent(afterMode, forKey: .afterMode)
    try container.encodeIfPresent(beforeFilter, forKey: .beforeFilter)
    try container.encodeIfPresent(afterFilter, forKey: .afterFilter)
    try container.encodeIfPresent(beforeAgentAccess, forKey: .beforeAgentAccess)
    try container.encodeIfPresent(afterAgentAccess, forKey: .afterAgentAccess)
    try container.encodeIfPresent(beforeAgentNarrowAllow, forKey: .beforeAgentNarrowAllow)
    try container.encodeIfPresent(afterAgentNarrowAllow, forKey: .afterAgentNarrowAllow)
    try container.encodeIfPresent(reason, forKey: .reason)
    try container.encodeIfPresent(added, forKey: .added)
    try container.encodeIfPresent(skipped, forKey: .skipped)
    try container.encodeIfPresent(answered, forKey: .answered)
  }
}

/// Who made a recorded write, in parts kept apart: `identity`, which the host verified and, under
/// its `observed` key, observed best effort; `role`, which the host decided; and `claimedClient`,
/// which the client said about itself and nothing checked.
///
/// On the wire: `{"identity": {…}, "role": "agent", "claimedClient": {"name": …, "version": …}}`.
/// The service's own entries have an identity of kind `service`, no role and no claim; an entry
/// from a caller that claimed nothing has no `claimedClient` key. Read tolerantly, like every
/// answer.
public struct AuditActor: Hashable, Sendable {
  /// The caller as the host verified it, and under `observed`, as it saw it best effort.
  public var identity: CallerIdentity
  /// The caller's role, as the host decided it; nil for what the service does on its own.
  public var role: Open<CallerRole>?
  /// What the client said about itself. Untrusted: never evidence of who called.
  public var claimedClient: ClaimedClient?

  public init(identity: CallerIdentity, role: CallerRole?, claimedClient: ClaimedClient? = nil) {
    self.identity = identity
    self.role = role.map(Open.known)
    self.claimedClient = claimedClient
  }

  /// The service itself, acting on its own in `session`.
  public static func service(session: UUID) -> AuditActor {
    AuditActor(identity: .service(session: session), role: nil)
  }
}

extension AuditActor: Codable {
  private enum CodingKeys: String, CodingKey {
    case identity, role, claimedClient
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    identity = try container.decode(CallerIdentity.self, forKey: .identity)
    role = try container.decodeUnlessAbsent(Open<CallerRole>.self, forKey: .role)
    claimedClient = try container.decodeUnlessAbsent(ClaimedClient.self, forKey: .claimedClient)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(identity, forKey: .identity)
    try container.encodeIfPresent(role, forKey: .role)
    try container.encodeIfPresent(claimedClient, forKey: .claimedClient)
  }
}

extension AuditActor: CustomStringConvertible {
  /// Leaves out every string a caller could have chosen, as `CallerIdentity` and `ClaimedClient`
  /// do.
  public var description: String {
    let role = role.map { "role: \($0.withheldDescription), " } ?? ""
    let claim = claimedClient.map { ", claimedClient: \($0)" } ?? ""
    return "AuditActor(\(role)identity: \(identity)\(claim))"
  }
}

/// What a recorded write was. A newer service may add values; a client keeps one it does not know
/// as unknown.
public enum AuditAction: String, Hashable, Sendable, Codable, CaseIterable {
  case addRule
  case removeRule
  case updateRule
  /// A change of the mode.
  case setMode
  /// A pause of the filter, or a new end for one.
  case pauseFilter
  /// The end of a pause by a caller.
  case resumeFilter
  /// A pause reached its end, and the service recorded that the filter runs again.
  case expirePause
  /// A person approved a proposal: one entry for each change it made.
  case approveProposal
  /// A person rejected a proposal.
  case rejectProposal
  /// A proposal nobody approved or rejected reached its `expiresAt`.
  case expireProposal
  /// An import of a rules file: one entry for all of its rules, with how many were added and
  /// skipped.
  case importRules
  /// Agent access turned on or off.
  case setAgentAccess
  /// Agents' narrow allows turned on or off.
  case setAgentNarrowAllow
  /// A person answered a connection alert, with a rule or, for `once`, without one. The entry's
  /// `answered` holds the alert and the choice.
  case answerAlert
}

/// Why the write gate let a change be made, besides the caller's role. A newer service may add
/// values; a client keeps one it does not know as unknown.
public enum AuditReason: String, Hashable, Sendable, Codable, CaseIterable {
  /// An agent below `editor` made an allow rule at once because agents may allow narrowly and the
  /// rule is a narrow allow (`AgentNarrowAllow`), not because a person approved it.
  case narrowAgentAllow
}

extension AuditReason: ExtensibleValue {}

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
  /// Nobody approved or rejected the proposal before its `expiresAt`, and nothing changed; or a
  /// pause reached its end, and the filter runs again; or the service removed a rule whose
  /// program quit, whose person logged out, or whose lifetime did not survive a restart.
  case expired
  /// The caller had made as many writes as it may in a while, so this one was refused before the
  /// write gate and nothing changed. Recorded once when a caller reaches the limit, not for every
  /// call refused after it: see `PolicyService`.
  case rateLimited
}

extension AuditAction: ExtensibleValue {}
extension AuditResult: ExtensibleValue {}

/// What `listAudit` says about the part of the log its entries come from, under the key
/// `auditPage` beside them: `{"audit": […], "auditPage": {"nextBefore": "…", "unreadable": 2}}`.
/// Left out when it has nothing to say; a client that does not know the key reads the entries
/// alone. Read tolerantly, like every answer.
public struct AuditPage: Hashable, Sendable {
  /// Set when older entries may pass the query: the id of the oldest entry in the answer, to send
  /// as the query's `before` to read on. Nil when the answer reaches back to the oldest entry the
  /// service keeps.
  public var nextBefore: UUID?
  /// How many stored entries in the part of the log the answer covers cannot be read: from the
  /// query's `before`, or the newest entry, to the oldest one in the answer, or to the oldest one
  /// kept when no more entries pass the query. They are not in the answer and could not be checked
  /// against the query, so any of them may have passed it. Nil when every one could be read;
  /// never 0.
  public var unreadable: Int?

  public init(nextBefore: UUID? = nil, unreadable: Int? = nil) {
    self.nextBefore = nextBefore
    self.unreadable = unreadable
  }
}

extension AuditPage: Codable {
  private enum CodingKeys: String, CodingKey {
    case nextBefore, unreadable
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    nextBefore = try container.decodeUnlessAbsent(UUID.self, forKey: .nextBefore)
    unreadable = try container.decodeUnlessAbsent(Int.self, forKey: .unreadable)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(nextBefore, forKey: .nextBefore)
    try container.encodeIfPresent(unreadable, forKey: .unreadable)
  }
}

/// Narrows `listAudit` to the entries that pass every criterion that is set, newest first, at
/// most `limit` of them: 100 unless set, and never more than 1,000. Nothing in it matches what a
/// client claimed about itself. To read further back, send the `nextBefore` of an answer as
/// `before`, with the same criteria.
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
  /// Only entries whose actor's verified `identity.name` is exactly this.
  public var actor: String?
  /// Only entries from this session: one connection's calls.
  public var session: UUID?
  /// At most this many entries, from 1 to `maximumLimit`.
  public var limit: Int?
  /// Only entries recorded before the entry with this id, as an answer's `nextBefore` names it. An
  /// id the log does not hold, never or no longer, is `notFound`. An entry id, not a position, so
  /// it neither moves as entries are added or dropped nor says how many there are.
  public var before: UUID?
  private var storedSince: WholeSecondDate?

  public init(
    since: Date? = nil, actor: String? = nil, session: UUID? = nil, limit: Int? = nil,
    before: UUID? = nil
  ) {
    self.storedSince = since.map(WholeSecondDate.init)
    self.actor = actor
    self.session = session
    self.limit = limit
    self.before = before
  }
}

extension AuditQuery: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case actor, session, limit, before
    case storedSince = "since"
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    storedSince = try container.decodeUnlessAbsent(WholeSecondDate.self, forKey: .storedSince)
    actor = try container.decodeUnlessAbsent(String.self, forKey: .actor)
    session = try container.decodeUnlessAbsent(UUID.self, forKey: .session)
    limit = try container.decodeUnlessAbsent(Int.self, forKey: .limit)
    before = try container.decodeUnlessAbsent(UUID.self, forKey: .before)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(storedSince, forKey: .storedSince)
    try container.encodeIfPresent(actor, forKey: .actor)
    try container.encodeIfPresent(session, forKey: .session)
    try container.encodeIfPresent(limit, forKey: .limit)
    try container.encodeIfPresent(before, forKey: .before)
  }
}
