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
/// The rules change only through `apply`, which takes only what the write gate authorized.
public struct PolicyState: Hashable, Sendable {
  public private(set) var rules: [Rule]
  public internal(set) var proposals: [ProposalRecord]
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

  /// Makes every change, or none: a change that cannot be made, such as one that would duplicate a
  /// rule or names a rule changed meanwhile, throws and leaves the rules as they were. Returns the
  /// rule each change acted on, in order: the rule it added or updated, or the rule as it was
  /// removed. An update keeps the rule's id, origin, author and date and raises its revision by
  /// one. The only code that changes the rules.
  package mutating func apply(
    _ changes: [AuthorizedChange], at now: Date, newID: () -> UUID
  ) throws(ControlError) -> [Rule] {
    var next = self
    var touched: [Rule] = []
    for authorized in changes {
      try next.check(authorized.change)
      switch authorized.change {
      case .addRule(let new):
        let rule = Rule(
          id: newID(), definition: new.definition, lifetime: new.lifetime, enabled: new.enabled,
          origin: authorized.origin, notes: new.notes, createdBy: authorized.createdBy,
          createdAt: now)
        next.rules.append(rule)
        touched.append(rule)
      case .removeRule(let id, let ifRevision):
        touched.append(next.rules.remove(at: try next.current(id, ifRevision: ifRevision)))
      case .updateRule(let id, let ifRevision, let set):
        let index = try next.current(id, ifRevision: ifRevision)
        var updated = set.applied(to: next.rules[index])
        updated.revision += 1
        next.rules[index] = updated
        touched.append(updated)
      }
    }
    rules = next.rules
    return touched
  }

  /// Marks every pending proposal whose `expiresAt` is at or before `now` as expired.
  mutating func expireProposals(at now: Date) {
    for index in proposals.indices
    where proposals[index].status == .pending && proposals[index].expiresAt <= now {
      proposals[index].status = .expired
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
      id: id, changes: changes, rationale: rationale, requestedBy: requester.name, status: status,
      createdAt: createdAt, expiresAt: expiresAt, resolvedBy: resolvedBy, resolvedAt: resolvedAt)
  }
}
