import ControlAPI
import Foundation
import TinyBouncerCore

/// Everything the policy service answers from: the rules, the proposals waiting for a person and
/// what the firewall is doing.
///
/// It holds what a `PolicySnapshot` is made from (the rules, active profile, mode and filter) and
/// not a snapshot itself, which keeps only the rules in force while `listRules` answers with all of
/// them. Held in memory for now; the rules store will load it from disk without changing how the
/// service handles requests.
///
/// The rules change only through `apply`, which takes only what the write gate authorized, and a
/// proposal only through `file`, `approve`, `reject` and `expireProposals`. Each of those appends
/// the audit entries for what it did in the same step, so nothing changes without an entry.
public struct PolicyState: Hashable, Sendable {
  /// The most entries `audit` keeps; past it, the oldest is dropped.
  public static let maximumAuditEntries = 10_000

  public private(set) var rules: [Rule]
  public private(set) var proposals: [ProposalRecord]
  /// Every write recorded, oldest first. Held in memory for now, so it starts empty with the
  /// service and keeps at most `maximumAuditEntries`, dropping the oldest; the SQLite store will
  /// keep it on disk instead.
  public private(set) var audit: [AuditEntry] = []
  public var filter: FilterState
  public var mode: OperationMode
  /// The profile whose rules apply next to the rules for every profile; nil when none is active.
  public var activeProfile: String?
  public var extensionHealth: ExtensionHealth
  /// The Tiny Bouncer release the service reports, such as `0.1.0`.
  public var productVersion: String

  public init(
    rules: [Rule],
    proposals: [ProposalRecord] = [],
    filter: FilterState,
    mode: OperationMode,
    activeProfile: String? = nil,
    extensionHealth: ExtensionHealth,
    productVersion: String
  ) {
    self.rules = rules
    self.proposals = proposals
    self.filter = filter
    self.mode = mode
    self.activeProfile = activeProfile
    self.extensionHealth = extensionHealth
    self.productVersion = productVersion
  }

  /// The rule `id`, if there is one.
  func rule(id: UUID) -> Rule? {
    rules.first { $0.id == id }
  }

  /// Throws what makes `change` impossible on these rules: `alreadyExists` for a rule with the
  /// same definition, whether or not it is enabled, in force or in another profile; `notFound`
  /// for a rule that is not there; `revisionConflict` for one changed since the caller saw it;
  /// `invalidRequest` for an update that sets nothing, or changes nothing; `alreadyExists` for an
  /// update that would give a rule a new definition another rule has.
  /// The request path and `apply` both ask, so a dry run, a request and an approval fail alike.
  func check(_ change: PolicyChange) throws(ControlError) {
    switch change {
    case .addRule(let new):
      if let existing = rules.first(where: { $0.definition == new.definition }) {
        throw .alreadyExists(ruleID: existing.id)
      }
    case .removeRule(let id, let ifRevision):
      _ = try current(id, ifRevision: ifRevision)
    case .updateRule(let id, let ifRevision, let set):
      guard !set.isEmpty else { throw .invalidRequest(reason: "set names nothing to change") }
      let rule = rules[try current(id, ifRevision: ifRevision)]
      let updated = set.applied(to: rule)
      guard updated != rule else {
        throw .invalidRequest(reason: "set changes nothing: the rule already has what it names")
      }
      if updated.definition != rule.definition,
        let existing = rules.first(where: { $0.id != id && $0.definition == updated.definition })
      {
        throw .alreadyExists(ruleID: existing.id)
      }
    }
  }

  /// The index of rule `id`, as long as it is still at `ifRevision`.
  private func current(_ id: UUID, ifRevision: Int) throws(ControlError) -> Int {
    guard let index = rules.firstIndex(where: { $0.id == id }) else { throw .notFound }
    guard rules[index].revision == ifRevision else {
      throw .revisionConflict(current: rules[index].revision)
    }
    return index
  }

  /// Makes every change, or none, on `actor`'s request, recording `client` as what it claimed to
  /// be: a change that cannot be made, such as one
  /// that would duplicate a rule or names a rule changed meanwhile, throws and leaves the rules
  /// and the audit log as they were. Returns the rule each change acted on, in order: the rule it
  /// added or updated, or the rule as it was removed; and the audit entry recording each. An
  /// update keeps the rule's id, origin, author and date and raises its revision by one. The only
  /// code that changes the rules.
  package mutating func apply(
    _ changes: [AuthorizedChange], by actor: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) throws(ControlError) -> (rules: [Rule], auditIDs: [UUID]) {
    try apply(
      changes, by: actor.auditActor(claiming: client), approving: nil, at: now, newID: newID)
  }

  /// `apply`, recorded as `approveProposal` of `proposalID` when it is set.
  private mutating func apply(
    _ changes: [AuthorizedChange], by actor: AuditActor, approving proposalID: UUID?, at now: Date,
    newID: () -> UUID
  ) throws(ControlError) -> (rules: [Rule], auditIDs: [UUID]) {
    let made = try making(changes, at: now, newID: newID)
    rules = made.rules
    let auditIDs = made.touched.map { change, before, after in
      record(
        AuditEntry(
          id: newID(), at: now, actor: actor,
          action: proposalID == nil ? change.auditAction : .approveProposal, result: .applied,
          ruleID: (after ?? before)?.id, proposalID: proposalID, before: before, after: after))
    }
    return (made.touched.compactMap { $0.after ?? $0.before }, auditIDs)
  }

  /// The rules once every change is made, and what each did, worked out on a copy that is gone
  /// when this returns, so the audit log is appended to in place afterwards. Throws, without
  /// changing anything, when a change cannot be made.
  private func making(_ changes: [AuthorizedChange], at now: Date, newID: () -> UUID)
    throws(ControlError) -> (
      rules: [Rule], touched: [(change: PolicyChange, before: Rule?, after: Rule?)]
    )
  {
    var next = self
    var touched: [(change: PolicyChange, before: Rule?, after: Rule?)] = []
    for authorized in changes {
      try next.check(authorized.change)
      switch authorized.change {
      case .addRule(let new):
        let rule = Rule(
          id: newID(), definition: new.definition, lifetime: new.lifetime, enabled: new.enabled,
          origin: authorized.origin, notes: new.notes, createdBy: authorized.createdBy,
          createdAt: now)
        next.rules.append(rule)
        touched.append((authorized.change, nil, rule))
      case .removeRule(let id, let ifRevision):
        let removed = next.rules.remove(at: try next.current(id, ifRevision: ifRevision))
        touched.append((authorized.change, removed, nil))
      case .updateRule(let id, let ifRevision, let set):
        let index = try next.current(id, ifRevision: ifRevision)
        let before = next.rules[index]
        var updated = set.applied(to: before)
        updated.revision += 1
        next.rules[index] = updated
        touched.append((authorized.change, before, updated))
      }
    }
    return (next.rules, touched)
  }

  /// Files `change` as a pending proposal from `requester`, waiting `Proposal.lifetime`, and
  /// records it with `client` as what the requester claimed to be.
  package mutating func file(
    _ change: PolicyChange, rationale: String, by requester: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) -> (proposal: ProposalRecord, auditID: UUID) {
    let proposal = ProposalRecord(
      id: newID(), changes: [change], rationale: rationale, requester: requester, createdAt: now,
      expiresAt: now.wholeSeconds + Proposal.lifetime)
    proposals.append(proposal)
    let auditID = record(
      AuditEntry(
        id: newID(), at: now, actor: requester.auditActor(claiming: client),
        action: change.auditAction, result: .proposed, ruleID: change.ruleID,
        proposalID: proposal.id))
    return (proposal, auditID)
  }

  /// Records that the gate refused `caller`, which claimed to be `client`, the `change`; nothing
  /// else changes.
  package mutating func recordRefusal(
    of change: PolicyChange, by caller: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) {
    record(
      AuditEntry(
        id: newID(), at: now, actor: caller.auditActor(claiming: client),
        action: change.auditAction, result: .refused, ruleID: change.ruleID))
  }

  /// Makes every change of the pending proposal `id` on the say of `approver`, which claimed to be
  /// `client`, marks it approved and
  /// records one entry per change, all in one step; or throws, such as `notPending`, and changes
  /// nothing. `authorized` holds its changes as the gate allowed them.
  package mutating func approve(
    _ id: UUID, authorized: [AuthorizedChange], by approver: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) throws(ControlError) -> ProposalResolution {
    let actor = approver.auditActor(claiming: client)
    let index = try pendingIndex(of: id)
    // Makes every change and records it, or throws having changed nothing; nothing after it can
    // fail, so the proposal is approved in the same step.
    let applied = try apply(authorized, by: actor, approving: id, at: now, newID: newID)
    // A proposal always holds a change; if one ever holds none, its approval is still recorded.
    let auditID =
      applied.auditIDs.first
      ?? record(
        AuditEntry(
          id: newID(), at: now, actor: actor, action: .approveProposal, result: .applied,
          proposalID: id))
    resolve(index, as: .approved, by: approver, at: now)
    return ProposalResolution(
      proposal: proposals[index].proposal, rules: applied.rules, auditID: auditID)
  }

  /// Closes the pending proposal `id` without changing a rule, and records it with `client` as
  /// what `person` claimed to be.
  package mutating func reject(
    _ id: UUID, by person: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) throws(ControlError) -> ProposalResolution {
    let index = try pendingIndex(of: id)
    let auditID = record(
      AuditEntry(
        id: newID(), at: now, actor: person.auditActor(claiming: client),
        action: .rejectProposal, result: .rejected, proposalID: id))
    resolve(index, as: .rejected, by: person, at: now)
    return ProposalResolution(proposal: proposals[index].proposal, rules: [], auditID: auditID)
  }

  /// Marks every pending proposal whose `expiresAt` is at or before `now` as expired, recording
  /// each as done by the service itself in `serviceSession`.
  mutating func expireProposals(at now: Date, serviceSession: UUID, newID: () -> UUID) {
    for index in proposals.indices
    where proposals[index].status == .pending && proposals[index].expiresAt <= now {
      proposals[index].status = .expired
      record(
        AuditEntry(
          id: newID(), at: now, actor: .service(session: serviceSession),
          action: .expireProposal, result: .expired, proposalID: proposals[index].id))
    }
  }

  /// The index of proposal `id`, which must be pending.
  private func pendingIndex(of id: UUID) throws(ControlError) -> Int {
    guard let index = proposals.firstIndex(where: { $0.id == id }) else { throw .notFound }
    guard proposals[index].status == .pending else {
      throw .notPending(status: .known(proposals[index].status))
    }
    return index
  }

  private mutating func resolve(
    _ index: Int, as status: ProposalStatus, by person: Caller, at now: Date
  ) {
    proposals[index].status = status
    proposals[index].resolvedBy = person.identity.name
    proposals[index].resolvedAt = now.wholeSeconds
  }

  /// Appends `entry`, dropping the oldest past `maximumAuditEntries`, and returns its id.
  @discardableResult
  private mutating func record(_ entry: AuditEntry) -> UUID {
    audit.append(entry)
    if audit.count > Self.maximumAuditEntries {
      audit.removeFirst(audit.count - Self.maximumAuditEntries)
    }
    return entry.id
  }
}

extension PolicyChange {
  /// How the audit log names a request for this change.
  fileprivate var auditAction: AuditAction {
    switch self {
    case .addRule: .addRule
    case .removeRule: .removeRule
    case .updateRule: .updateRule
    }
  }
}

/// A proposal as the service keeps it: the wire `Proposal` and who asked, whose role decides the
/// provenance of the rules approving it makes.
public struct ProposalRecord: Identifiable, Hashable, Sendable {
  public let id: UUID
  public let changes: [PolicyChange]
  public let rationale: String
  public let requester: Caller
  /// Whole seconds.
  public let createdAt: Date
  /// Whole seconds.
  public let expiresAt: Date
  public internal(set) var status: ProposalStatus
  public internal(set) var resolvedBy: String?
  public internal(set) var resolvedAt: Date?

  public init(
    id: UUID, changes: [PolicyChange], rationale: String, requester: Caller, createdAt: Date,
    expiresAt: Date, status: ProposalStatus = .pending, resolvedBy: String? = nil,
    resolvedAt: Date? = nil
  ) {
    self.id = id
    self.changes = changes
    self.rationale = rationale
    self.requester = requester
    self.createdAt = createdAt.wholeSeconds
    self.expiresAt = expiresAt.wholeSeconds
    self.status = status
    self.resolvedBy = resolvedBy
    self.resolvedAt = resolvedAt?.wholeSeconds
  }

  /// The proposal as the Control API answers with it.
  public var proposal: Proposal {
    Proposal(
      id: id, changes: changes, rationale: rationale, requestedBy: requester.identity.name,
      status: status,
      createdAt: createdAt, expiresAt: expiresAt, resolvedBy: resolvedBy, resolvedAt: resolvedAt)
  }
}
