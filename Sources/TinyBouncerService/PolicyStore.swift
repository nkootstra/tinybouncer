import ControlAPI
import Foundation
import TinyBouncerCore

/// Where the policy service keeps what must survive a restart: the rules, the proposals, the audit
/// log, the mode, the filter state and agent access.
///
/// The service loads the rules, proposals, mode and filter state once when it starts and then
/// commits what each request changed before it answers, so what it holds in memory is always what
/// the store holds. The audit log stays in the store: the service reads the part a request asks
/// for. Implementations need not be `Sendable`: the service takes the store as `sending` and calls
/// it only from its own isolation.
public protocol PolicyStore {
  /// Everything the store holds but the audit log, or why it cannot be read. A store refuses the
  /// whole load rather than leave out a rule, proposal or setting it cannot read: a missing deny
  /// rule would let its traffic through. An audit entry it cannot read only counts in
  /// `StoredPolicy.unreadableAuditEntries`: a damaged log must not take the rules down with it.
  func load() throws(PolicyStoreIssue) -> StoredPolicy

  /// Keeps everything `commit` describes, or, when it throws, nothing of it.
  func commit(_ commit: PolicyCommit) throws

  /// The newest `limit` audit entries that pass `query`, newest first: the reverse of the order
  /// they were recorded in, which a clock set back cannot disturb. Only those recorded before the
  /// entry `query.before`, when set; nil when the store holds no entry with that id. `limit` is
  /// from 1 to `AuditQuery.maximumLimit`; `query.limit` is ignored.
  func audit(matching query: AuditQuery, limit: Int) throws(PolicyStoreIssue) -> StoredAuditPage?
}

/// What a store answers a read of its audit log with.
public struct StoredAuditPage: Hashable, Sendable {
  /// The entries that passed the query, newest first.
  public var entries: [AuditEntry]
  /// How many stored entries from the newest to the oldest in `entries`, or to the oldest kept
  /// when fewer than the limit passed, cannot be read and so could not be checked against the
  /// query. A store never skips one without counting it.
  public var unreadable: Int
  /// The id of the oldest entry in `entries` when the store holds older entries a read on from it
  /// would meet; nil when it does not.
  public var nextBefore: UUID?

  public init(entries: [AuditEntry] = [], unreadable: Int = 0, nextBefore: UUID? = nil) {
    self.entries = entries
    self.unreadable = unreadable
    self.nextBefore = nextBefore
  }
}

/// What a store loads: the rules, the proposals, resolved and expired ones included, the mode and
/// the filter state.
public struct StoredPolicy: Hashable, Sendable {
  public var rules: [Rule]
  public var proposals: [ProposalRecord]
  /// The mode last set through the service; nil until one was, and the service starts in the mode
  /// its host gave it.
  public var mode: OperationMode?
  /// The filter state last set through the service, such as a pause and its end; nil until one
  /// was, and the service starts in the state its host gave it.
  public var filter: FilterState?
  /// Agent access last set through the service; nil until it was, and the service starts with the
  /// access its host gave it.
  public var agentAccess: AgentAccess?
  /// Whether agents may allow narrowly, last set through the service; nil until it was, and the
  /// service starts with it off.
  public var agentNarrowAllow: AgentNarrowAllow?
  /// The person's switches for the built-in rules; nil until one was switched, and every built-in
  /// rule is on.
  public var builtInSwitches: BuiltInSwitches?
  /// How many audit entries the store holds but cannot read. Nothing deletes or rewrites them.
  public var unreadableAuditEntries: Int

  public init(
    rules: [Rule] = [], proposals: [ProposalRecord] = [], mode: OperationMode? = nil,
    filter: FilterState? = nil, agentAccess: AgentAccess? = nil,
    agentNarrowAllow: AgentNarrowAllow? = nil, builtInSwitches: BuiltInSwitches? = nil,
    unreadableAuditEntries: Int = 0
  ) {
    self.rules = rules
    self.proposals = proposals
    self.mode = mode
    self.filter = filter
    self.agentAccess = agentAccess
    self.agentNarrowAllow = agentNarrowAllow
    self.builtInSwitches = builtInSwitches
    self.unreadableAuditEntries = unreadableAuditEntries
  }
}

/// Everything one request changed, which a store keeps all of or none of.
///
/// A proposal is never removed: once resolved or expired it stays, as history. The audit log is
/// only appended to.
public struct PolicyCommit: Hashable, Sendable {
  /// Rules with ids the store does not hold yet.
  public var addedRules: [Rule] = []
  /// Rules that replace the ones with the same id.
  public var updatedRules: [Rule] = []
  /// The ids of rules to remove.
  public var removedRuleIDs: [UUID] = []
  /// Proposals with ids the store does not hold yet.
  public var addedProposals: [ProposalRecord] = []
  /// Proposals that replace the ones with the same id, such as one approved or expired.
  public var updatedProposals: [ProposalRecord] = []
  /// Audit entries to append, oldest first.
  public var appendedAudit: [AuditEntry] = []
  /// The mode to keep from now on; nil leaves it as it is.
  public var mode: OperationMode?
  /// The filter state to keep from now on; nil leaves it as it is.
  public var filter: FilterState?
  /// Agent access to keep from now on; nil leaves it as it is.
  public var agentAccess: AgentAccess?
  /// Whether agents may allow narrowly, to keep from now on; nil leaves it as it is.
  public var agentNarrowAllow: AgentNarrowAllow?
  /// The built-in switches to keep from now on, all of them; nil leaves them as they are.
  public var builtInSwitches: BuiltInSwitches?

  public init(
    addedRules: [Rule] = [], updatedRules: [Rule] = [], removedRuleIDs: [UUID] = [],
    addedProposals: [ProposalRecord] = [], updatedProposals: [ProposalRecord] = [],
    appendedAudit: [AuditEntry] = [], mode: OperationMode? = nil, filter: FilterState? = nil,
    agentAccess: AgentAccess? = nil, agentNarrowAllow: AgentNarrowAllow? = nil,
    builtInSwitches: BuiltInSwitches? = nil
  ) {
    self.addedRules = addedRules
    self.updatedRules = updatedRules
    self.removedRuleIDs = removedRuleIDs
    self.addedProposals = addedProposals
    self.updatedProposals = updatedProposals
    self.appendedAudit = appendedAudit
    self.mode = mode
    self.filter = filter
    self.agentAccess = agentAccess
    self.agentNarrowAllow = agentNarrowAllow
    self.builtInSwitches = builtInSwitches
  }

  /// Nothing changed, so there is nothing to commit.
  public var isEmpty: Bool {
    addedRules.isEmpty && updatedRules.isEmpty && removedRuleIDs.isEmpty
      && addedProposals.isEmpty && updatedProposals.isEmpty && appendedAudit.isEmpty
      && mode == nil && filter == nil && agentAccess == nil && agentNarrowAllow == nil
      && builtInSwitches == nil
  }
}

/// Why a store cannot be loaded.
public enum PolicyStoreIssue: Error, Hashable, Sendable {
  /// The file belongs to something else.
  case notOurs
  /// The file was written by a newer release, at schema `version`.
  case newer(version: Int)
  /// The file cannot be read, or holds something this release cannot read. `reason` names the
  /// place, such as a table and id, and may quote the file, so it is untrusted.
  case unreadable(reason: String)
}

/// A store in memory, gone with the process: what tests and the fake extension use. Keeps at most
/// `maximumAuditEntries` audit entries, dropping the oldest.
public final class InMemoryPolicyStore: PolicyStore {
  /// The most audit entries the store keeps.
  public static let maximumAuditEntries = 10_000

  private var stored: StoredPolicy
  /// Every audit entry it keeps, oldest first.
  public private(set) var audit: [AuditEntry]

  /// A store holding `stored` and the newest `maximumAuditEntries` of `audit`, given oldest first.
  public init(_ stored: StoredPolicy = StoredPolicy(), audit: [AuditEntry] = []) {
    self.stored = stored
    self.audit = Array(audit.suffix(Self.maximumAuditEntries))
  }

  public func load() -> StoredPolicy {
    stored
  }

  public func audit(matching query: AuditQuery, limit: Int) -> StoredAuditPage? {
    var end = audit.endIndex
    if let before = query.before {
      guard let index = audit.firstIndex(where: { $0.id == before }) else { return nil }
      end = index
    }
    var page = StoredAuditPage()
    var index = end
    while index > audit.startIndex, page.entries.count < limit {
      index -= 1
      if query.passes(audit[index]) { page.entries.append(audit[index]) }
    }
    if page.entries.count == limit, audit[..<index].contains(where: query.passes) {
      page.nextBefore = page.entries.last?.id
    }
    return page
  }

  /// Throws `InMemoryPolicyStore.Mismatch`, keeping nothing, when the commit adds what is there
  /// or changes what is not.
  public func commit(_ commit: PolicyCommit) throws {
    // Everything that can throw comes first; the audit log is appended to in place.
    let rules = try Self.applying(
      added: commit.addedRules, updated: commit.updatedRules, removed: commit.removedRuleIDs,
      to: stored.rules)
    let proposals = try Self.applying(
      added: commit.addedProposals, updated: commit.updatedProposals, removed: [],
      to: stored.proposals)
    stored.rules = rules
    stored.proposals = proposals
    if let mode = commit.mode { stored.mode = mode }
    if let filter = commit.filter { stored.filter = filter }
    if let access = commit.agentAccess { stored.agentAccess = access }
    if let setting = commit.agentNarrowAllow { stored.agentNarrowAllow = setting }
    if let switches = commit.builtInSwitches { stored.builtInSwitches = switches }
    audit.append(contentsOf: commit.appendedAudit)
    if audit.count > Self.maximumAuditEntries {
      audit.removeFirst(audit.count - Self.maximumAuditEntries)
    }
  }

  /// A commit that does not fit what the store holds.
  public struct Mismatch: Error, Hashable, Sendable {
    public let id: UUID
  }

  private static func applying<Item: Identifiable<UUID>>(
    added: [Item], updated: [Item], removed: [UUID], to items: [Item]
  ) throws -> [Item] {
    var items = items
    for id in removed {
      guard let index = items.firstIndex(where: { $0.id == id }) else { throw Mismatch(id: id) }
      items.remove(at: index)
    }
    for item in updated {
      guard let index = items.firstIndex(where: { $0.id == item.id }) else {
        throw Mismatch(id: item.id)
      }
      items[index] = item
    }
    for item in added {
      guard !items.contains(where: { $0.id == item.id }) else { throw Mismatch(id: item.id) }
      items.append(item)
    }
    return items
  }
}

extension AuditQuery {
  /// Whether `entry` passes every criterion that is set but `limit`. Nothing in it looks at what a
  /// client claimed about itself.
  package func passes(_ entry: AuditEntry) -> Bool {
    (since.map { entry.at >= $0 } ?? true)
      && (actor.map { entry.actor.identity.name == $0 } ?? true)
      && (session.map { entry.actor.identity.session == $0 } ?? true)
  }
}
