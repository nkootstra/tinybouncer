import Foundation
import TinyBouncerCore

/// Changes a caller asked for that widen access, waiting for a person to approve or reject them.
///
/// The service files one when an `agent` or `operator` asks for a change it may not make on its
/// own. Read tolerantly, like every answer: fields this version does not know are ignored, a newer
/// `status` is kept as unknown, and so is a change this version cannot read, whole. Dates are ISO
/// 8601 UTC strings with second precision; `resolvedBy` and `resolvedAt` are left out until a
/// person approves or rejects it.
public struct Proposal: Identifiable, Hashable, Sendable {
  /// The most Unicode scalars a `rationale` may hold in a request.
  public static let maximumRationaleLength = 500
  /// How long a proposal waits for a person before it expires: 24 hours.
  public static let lifetime: TimeInterval = 24 * 60 * 60
  /// The most proposals that may be pending at once.
  public static let maximumPending = 100

  public var id: UUID
  /// What approving the proposal would do, all together or not at all.
  public var changes: [Open<PolicyChange>]
  /// Why the caller asked, in its own words. Untrusted text.
  public var rationale: String
  /// The name of the caller that asked.
  public var requestedBy: String
  public var status: Open<ProposalStatus>
  /// Cut to whole seconds, as JSON stores it.
  public var createdAt: Date {
    get { storedCreatedAt.date }
    set { storedCreatedAt = WholeSecondDate(newValue) }
  }
  /// The moment the proposal stops waiting: from then on it is `expired`. Whole seconds.
  public var expiresAt: Date {
    get { storedExpiresAt.date }
    set { storedExpiresAt = WholeSecondDate(newValue) }
  }
  /// The name of the person who approved or rejected it.
  public var resolvedBy: String?
  /// When it was approved or rejected. Whole seconds.
  public var resolvedAt: Date? {
    get { storedResolvedAt?.date }
    set { storedResolvedAt = newValue.map(WholeSecondDate.init) }
  }
  private var storedCreatedAt: WholeSecondDate
  private var storedExpiresAt: WholeSecondDate
  private var storedResolvedAt: WholeSecondDate?

  public init(
    id: UUID,
    changes: [PolicyChange],
    rationale: String,
    requestedBy: String,
    status: ProposalStatus,
    createdAt: Date,
    expiresAt: Date,
    resolvedBy: String? = nil,
    resolvedAt: Date? = nil
  ) {
    self.id = id
    self.changes = changes.map(Open.known)
    self.rationale = rationale
    self.requestedBy = requestedBy
    self.status = .known(status)
    self.storedCreatedAt = WholeSecondDate(createdAt)
    self.storedExpiresAt = WholeSecondDate(expiresAt)
    self.resolvedBy = resolvedBy
    self.storedResolvedAt = resolvedAt.map(WholeSecondDate.init)
  }
}

extension Proposal: Codable {
  private enum CodingKeys: String, CodingKey {
    case id, changes, rationale, requestedBy, status, resolvedBy
    case storedCreatedAt = "createdAt"
    case storedExpiresAt = "expiresAt"
    case storedResolvedAt = "resolvedAt"
  }

  /// Ignores keys it does not know; refuses `null` where a key may be left out, as the schema does.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    id = try container.decode(UUID.self, forKey: .id)
    changes = try container.decode([Open<PolicyChange>].self, forKey: .changes)
    rationale = try container.decode(String.self, forKey: .rationale)
    requestedBy = try container.decode(String.self, forKey: .requestedBy)
    status = try container.decode(Open<ProposalStatus>.self, forKey: .status)
    storedCreatedAt = try container.decode(WholeSecondDate.self, forKey: .storedCreatedAt)
    storedExpiresAt = try container.decode(WholeSecondDate.self, forKey: .storedExpiresAt)
    resolvedBy = try container.decodeUnlessAbsent(String.self, forKey: .resolvedBy)
    storedResolvedAt = try container.decodeUnlessAbsent(
      WholeSecondDate.self, forKey: .storedResolvedAt)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(changes, forKey: .changes)
    try container.encode(rationale, forKey: .rationale)
    try container.encode(requestedBy, forKey: .requestedBy)
    try container.encode(status, forKey: .status)
    try container.encode(storedCreatedAt, forKey: .storedCreatedAt)
    try container.encode(storedExpiresAt, forKey: .storedExpiresAt)
    try container.encodeIfPresent(resolvedBy, forKey: .resolvedBy)
    try container.encodeIfPresent(storedResolvedAt, forKey: .storedResolvedAt)
  }
}

/// Where a proposal stands. A newer service may add values; a client keeps one it does not know
/// as unknown.
public enum ProposalStatus: String, Hashable, Sendable, Codable, CaseIterable {
  /// Waiting for a person.
  case pending
  /// A person approved it and its changes were made.
  case approved
  /// A person rejected it; nothing was changed.
  case rejected
  /// Nobody approved or rejected it before `expiresAt`; nothing was changed.
  case expired
}

/// Whether a change can only take traffic away or may let more through.
public enum ChangeEffect: String, Hashable, Sendable, Codable, CaseIterable {
  /// No connection gets a more permissive verdict than before, whatever the rules, mode and time.
  case tightening
  /// Some connection may get a more permissive verdict. Anything not shown to tighten is widening.
  case widening
}

/// What the service did with a requested change, or would do with it in a dry run.
public enum ChangeStatus: String, Hashable, Sendable, Codable, CaseIterable {
  /// The change was made: `rule` is the rule it added or updated, or the rule as it was removed;
  /// for a change of the mode, `mode` is the mode now, and for a pause or a resume, `filter` is
  /// the filter state now.
  case applied
  /// The change was filed for a person to approve: `proposal` is the proposal.
  case proposed
  /// A dry run: the change would be made, and `effect` says how it would change traffic.
  case wouldApply
  /// A dry run: the change would be filed as a proposal, and `effect` says why.
  case wouldPropose
}

extension ProposalStatus: ExtensibleValue {}
extension ChangeEffect: ExtensibleValue {}
extension ChangeStatus: ExtensibleValue {}

/// The answer to a call that changes the policy.
///
/// On the wire: `{"status": "applied", "rule": {…}}`, or `{"status": "applied", "mode": "alert"}`
/// for a change of the mode, `{"status": "applied", "filter": "running"}` for a pause or a resume,
/// `{"status": "proposed", "proposal": {…}}`, or for a dry run `{"status": "wouldApply" | "wouldPropose", "effect": "tightening" |
/// "widening"}`. A change that was made or filed also names the `auditID` of the audit entry
/// that records it. A newer `status` or `effect` is kept as unknown, and fields this version does
/// not know are ignored; a known status without the field it names cannot be read.
public struct ChangeOutcome: Hashable, Sendable {
  public var status: Open<ChangeStatus>
  public var effect: Open<ChangeEffect>?
  public var rule: Rule?
  /// The mode once a change of the mode was applied.
  public var mode: Open<OperationMode>?
  /// The filter state once a pause or a resume was applied.
  public var filter: Open<FilterState>?
  /// Agent access once turning it on or off was applied.
  public var agentAccess: Open<AgentAccess>?
  /// The setting once turning agents' narrow allows on or off was applied.
  public var agentNarrowAllow: Open<AgentNarrowAllow>?
  public var proposal: Proposal?
  /// The audit entry that records the change; nil for a dry run, which is not recorded.
  public var auditID: UUID?

  public static func applied(_ rule: Rule, auditID: UUID? = nil) -> ChangeOutcome {
    ChangeOutcome(status: .known(.applied), rule: rule, auditID: auditID)
  }

  public static func applied(mode: OperationMode, auditID: UUID? = nil) -> ChangeOutcome {
    ChangeOutcome(status: .known(.applied), mode: .known(mode), auditID: auditID)
  }

  public static func applied(filter: FilterState, auditID: UUID? = nil) -> ChangeOutcome {
    ChangeOutcome(status: .known(.applied), filter: .known(filter), auditID: auditID)
  }

  public static func applied(agentAccess: AgentAccess, auditID: UUID? = nil) -> ChangeOutcome {
    ChangeOutcome(status: .known(.applied), agentAccess: .known(agentAccess), auditID: auditID)
  }

  public static func applied(agentNarrowAllow: AgentNarrowAllow, auditID: UUID? = nil)
    -> ChangeOutcome
  {
    ChangeOutcome(
      status: .known(.applied), agentNarrowAllow: .known(agentNarrowAllow), auditID: auditID)
  }

  public static func proposed(_ proposal: Proposal, auditID: UUID? = nil) -> ChangeOutcome {
    ChangeOutcome(status: .known(.proposed), proposal: proposal, auditID: auditID)
  }

  public static func wouldApply(_ effect: ChangeEffect) -> ChangeOutcome {
    ChangeOutcome(status: .known(.wouldApply), effect: .known(effect))
  }

  public static func wouldPropose(_ effect: ChangeEffect) -> ChangeOutcome {
    ChangeOutcome(status: .known(.wouldPropose), effect: .known(effect))
  }

  public init(
    status: Open<ChangeStatus>, effect: Open<ChangeEffect>? = nil, rule: Rule? = nil,
    mode: Open<OperationMode>? = nil, filter: Open<FilterState>? = nil,
    agentAccess: Open<AgentAccess>? = nil, agentNarrowAllow: Open<AgentNarrowAllow>? = nil,
    proposal: Proposal? = nil, auditID: UUID? = nil
  ) {
    self.status = status
    self.effect = effect
    self.rule = rule
    self.mode = mode
    self.filter = filter
    self.agentAccess = agentAccess
    self.agentNarrowAllow = agentNarrowAllow
    self.proposal = proposal
    self.auditID = auditID
  }
}

extension ChangeOutcome: Codable {
  private enum CodingKeys: String, CodingKey {
    case status, effect, rule, mode, filter, agentAccess, agentNarrowAllow, proposal, auditID
  }

  /// An `applied` outcome names what the change acted on: `rule`, `mode`, `filter`,
  /// `agentAccess` or `agentNarrowAllow`.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      status: try container.decode(Open<ChangeStatus>.self, forKey: .status),
      effect: try container.decodeUnlessAbsent(Open<ChangeEffect>.self, forKey: .effect),
      rule: try container.decodeUnlessAbsent(Rule.self, forKey: .rule),
      mode: try container.decodeUnlessAbsent(Open<OperationMode>.self, forKey: .mode),
      filter: try container.decodeUnlessAbsent(Open<FilterState>.self, forKey: .filter),
      agentAccess: try container.decodeUnlessAbsent(
        Open<AgentAccess>.self, forKey: .agentAccess),
      agentNarrowAllow: try container.decodeUnlessAbsent(
        Open<AgentNarrowAllow>.self, forKey: .agentNarrowAllow),
      proposal: try container.decodeUnlessAbsent(Proposal.self, forKey: .proposal),
      auditID: try container.decodeUnlessAbsent(UUID.self, forKey: .auditID))
    let named: CodingKeys? =
      switch status {
      case .known(.applied):
        rule == nil && mode == nil && filter == nil && agentAccess == nil
          && agentNarrowAllow == nil ? .rule : nil
      case .known(.proposed): proposal == nil ? .proposal : nil
      case .known(.wouldApply), .known(.wouldPropose): effect == nil ? .effect : nil
      case .unknown: nil
      }
    if let named {
      throw DecodingError.keyNotFound(
        named, .init(codingPath: decoder.codingPath, debugDescription: "Missing for the status"))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(status, forKey: .status)
    try container.encodeIfPresent(effect, forKey: .effect)
    try container.encodeIfPresent(rule, forKey: .rule)
    try container.encodeIfPresent(mode, forKey: .mode)
    try container.encodeIfPresent(filter, forKey: .filter)
    try container.encodeIfPresent(agentAccess, forKey: .agentAccess)
    try container.encodeIfPresent(agentNarrowAllow, forKey: .agentNarrowAllow)
    try container.encodeIfPresent(proposal, forKey: .proposal)
    try container.encodeIfPresent(auditID, forKey: .auditID)
  }
}

/// A proposal after a person approved or rejected it, with the rule each of its rule changes acted
/// on, in the order of its changes: the rule a change added or updated, or the rule as a change
/// removed it. A change of the mode or the filter acts on no rule. None when it was rejected. `auditID` names the audit entry that records the resolution: for an
/// approval, the entry for its first change, the others following it. Fields this version does
/// not know are ignored.
public struct ProposalResolution: Hashable, Sendable {
  public var proposal: Proposal
  public var rules: [Rule]
  public var auditID: UUID?

  public init(proposal: Proposal, rules: [Rule], auditID: UUID? = nil) {
    self.proposal = proposal
    self.rules = rules
    self.auditID = auditID
  }
}

extension ProposalResolution: Codable {
  private enum CodingKeys: String, CodingKey {
    case proposal, rules, auditID
  }

  /// Refuses `null` for `auditID`, as the schema does; an older service leaves it out.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      proposal: try container.decode(Proposal.self, forKey: .proposal),
      rules: try container.decode([Rule].self, forKey: .rules),
      auditID: try container.decodeUnlessAbsent(UUID.self, forKey: .auditID))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(proposal, forKey: .proposal)
    try container.encode(rules, forKey: .rules)
    try container.encodeIfPresent(auditID, forKey: .auditID)
  }
}
