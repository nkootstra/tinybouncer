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

  /// The rule a change would duplicate: one with the same definition, whether or not it is
  /// enabled, in force or in another profile.
  func existingRule(for change: PolicyChange) -> Rule? {
    switch change {
    case .addRule(let new): rules.first { $0.definition == new.definition }
    }
  }

  /// Makes every change, or none: a change that cannot be made, such as one that would duplicate a
  /// rule, throws and leaves the rules as they were. Returns the rules the changes added, in
  /// order. The only code that changes the rules.
  package mutating func apply(
    _ changes: [AuthorizedChange], at now: Date, newID: () -> UUID
  ) throws(ControlError) -> [Rule] {
    var next = self
    var added: [Rule] = []
    for authorized in changes {
      if let existing = next.existingRule(for: authorized.change) {
        throw .alreadyExists(ruleID: existing.id)
      }
      switch authorized.change {
      case .addRule(let new):
        let rule = Rule(
          id: newID(), definition: new.definition, lifetime: new.lifetime, enabled: new.enabled,
          origin: authorized.origin, notes: new.notes, createdBy: authorized.createdBy,
          createdAt: now)
        next.rules.append(rule)
        added.append(rule)
      }
    }
    rules = next.rules
    return added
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
