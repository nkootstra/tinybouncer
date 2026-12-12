import ControlAPI
import Foundation
import TinyBouncerCore

/// Everything the policy service answers from: the rules, the proposals waiting for a person and
/// what the firewall is doing.
///
/// It holds what a `PolicySnapshot` is made from (the rules, active profile, mode and filter) and
/// not a snapshot itself, which keeps only the rules in force while `listRules` answers with all of
/// them. The service keeps the rules, proposals and audit log in a `PolicyStore` as well, and
/// commits what each request changed there before it answers.
///
/// The rules, the built-in switches, the mode and the filter change only through `apply` and `applyImport`, which take
/// only what the write gate authorized, and a proposal only through `file`, `fileImport`,
/// `approve`, `reject` and `expireProposals`; besides, `endPause` marks a pause that has ended as running. Each of those
/// appends the audit entries for what it did in the same step, so nothing changes without an
/// entry. The one exception is the start of a degraded service, which records nothing because it
/// can save nothing.
public struct PolicyState: Hashable, Sendable {
  /// The most rules the service keeps: as many as a rules file holds, so a file can hold them all.
  public static let maximumRules = RulesFile.maximumRules

  /// The rules a person, an agent or an import made. Built-in rules are not among them: see
  /// `builtIn` and `allRules`.
  public private(set) var rules: [Rule]
  /// The rules that ship with the product and the person's switches for them.
  public private(set) var builtIn: BuiltInRules
  public private(set) var proposals: [ProposalRecord]
  /// The audit entries recorded since the service last committed, oldest first: what one request
  /// recorded. The audit log itself is in the `PolicyStore`.
  public private(set) var audit: [AuditEntry] = []
  public private(set) var filter: FilterState
  public private(set) var mode: OperationMode
  /// Whether the MCP server may use the Control API. Changes no verdict; see `AgentAccess`.
  public private(set) var agentAccess: AgentAccess
  /// Whether an agent may allow narrowly without a person; see `AgentNarrowAllow`. Changes no
  /// verdict itself.
  public private(set) var agentNarrowAllow: AgentNarrowAllow
  /// The profile whose rules apply next to the rules for every profile; nil when none is active.
  public var activeProfile: String?
  public var extensionHealth: ExtensionHealth
  /// The Tiny Bouncer release the service reports, such as `0.1.0`.
  public var productVersion: String

  /// What a service has before its store holds anything: the shipped product's built-in rules,
  /// no rules of the person's, the filter running and the mode `alertOnRisk`, so a new install
  /// asks only about a risky program. A store that holds a mode, an older install's, keeps it
  /// (`adopt`). A fake or a test makes its own state with `init`.
  public static func newInstall(productVersion: String) -> PolicyState {
    PolicyState(
      rules: [], builtIn: .shipped, filter: .running, mode: newInstallMode,
      extensionHealth: .healthy, productVersion: productVersion)
  }

  /// The mode of a new install.
  public static let newInstallMode = OperationMode.alertOnRisk

  /// `builtIn` is `.none` unless the host passes the product's table (`BuiltInRules.shipped`),
  /// so a fake or a test never has the product's rules in its lists.
  public init(
    rules: [Rule],
    builtIn: BuiltInRules = .none,
    proposals: [ProposalRecord] = [],
    filter: FilterState,
    mode: OperationMode,
    agentAccess: AgentAccess = .on,
    agentNarrowAllow: AgentNarrowAllow = .off,
    activeProfile: String? = nil,
    extensionHealth: ExtensionHealth,
    productVersion: String
  ) {
    self.rules = rules
    self.builtIn = builtIn
    self.proposals = proposals
    self.filter = filter
    self.mode = mode
    self.agentAccess = agentAccess
    self.agentNarrowAllow = agentNarrowAllow
    self.activeProfile = activeProfile
    self.extensionHealth = extensionHealth
    self.productVersion = productVersion
  }

  /// The rules in force and listed: the built-in rules, then the person's. Built-in rules do not
  /// count toward `maximumRules`.
  public var allRules: [Rule] {
    builtIn.rules + rules
  }

  /// The rule `id`, built in or not, if there is one.
  func rule(id: UUID) -> Rule? {
    builtIn.rule(id: id) ?? rules.first { $0.id == id }
  }

  /// Throws what makes `change` impossible on these rules: `alreadyExists` for a rule with the
  /// same definition, whether or not it is enabled, in force or in another profile, and
  /// `invalidRequest` for a rule beyond `maximumRules`; `notFound`
  /// for a rule that is not there; `revisionConflict` for one changed since the caller saw it;
  /// `invalidRequest` for an update that sets nothing, or changes nothing; `alreadyExists` for an
  /// update that would give a rule a new definition another rule has; `invalidRequest` for the
  /// mode the firewall has already, for a pause outside 1 to `PolicyChange.maximumPauseMinutes`
  /// minutes or of a filter that is off, for resuming a filter that is not paused at `now`, and
  /// for the agent access in force already.
  /// The request path and `apply` both ask, so a dry run, a request and an approval fail alike.
  func check(_ change: PolicyChange, at now: Date) throws(ControlError) {
    switch change {
    case .addRule(let new):
      if let existing = allRules.first(where: { $0.definition == new.definition }) {
        throw .alreadyExists(ruleID: existing.id)
      }
      guard rules.count < Self.maximumRules else {
        throw .invalidRequest(reason: "the firewall keeps at most \(Self.maximumRules) rules")
      }
    case .removeRule(let id, let ifRevision):
      if builtIn.contains(id) { throw Self.builtInRefusal }
      _ = try current(id, ifRevision: ifRevision)
    case .updateRule(let id, let ifRevision, let set):
      guard !set.isEmpty else { throw .invalidRequest(reason: "set names nothing to change") }
      if builtIn.contains(id) {
        guard set.definition == nil, set.lifetime == nil, set.notes == nil else {
          throw Self.builtInRefusal
        }
      }
      let rule = try currentRule(id, ifRevision: ifRevision)
      let updated = set.applied(to: rule)
      guard updated != rule else {
        throw .invalidRequest(reason: "set changes nothing: the rule already has what it names")
      }
      if updated.definition != rule.definition,
        let existing = allRules.first(where: { $0.id != id && $0.definition == updated.definition })
      {
        throw .alreadyExists(ruleID: existing.id)
      }
    case .setMode(let new):
      guard new != mode else {
        throw .invalidRequest(reason: "the mode is \(mode.rawValue) already")
      }
    case .pauseFilter(let minutes):
      guard (1...PolicyChange.maximumPauseMinutes).contains(minutes) else {
        throw .invalidRequest(
          reason: "minutes must be from 1 to \(PolicyChange.maximumPauseMinutes)")
      }
      guard filter != .off else {
        throw .invalidRequest(reason: "the filter is off, so there is nothing to pause")
      }
    case .resumeFilter:
      guard case .paused = filter.asOf(now) else {
        throw .invalidRequest(reason: "the filter is not paused")
      }
    case .setAgentAccess(let new):
      guard new != agentAccess else {
        throw .invalidRequest(reason: "agent access is \(agentAccess.rawValue) already")
      }
    case .setAgentNarrowAllow(let new):
      guard new != agentNarrowAllow else {
        throw .invalidRequest(
          reason: "narrow allows by agents are \(agentNarrowAllow.rawValue) already")
      }
    }
  }

  /// What a change to a built-in rule other than switching it gets.
  static let builtInRefusal = ControlError.invalidRequest(
    reason: "a built-in rule cannot be removed or rewritten; it can only be switched on or off")

  /// The rule `id`, built in or not, as long as it is still at `ifRevision`.
  private func currentRule(_ id: UUID, ifRevision: Int) throws(ControlError) -> Rule {
    if let rule = builtIn.rule(id: id) {
      guard rule.revision == ifRevision else { throw .revisionConflict(current: rule.revision) }
      return rule
    }
    return rules[try current(id, ifRevision: ifRevision)]
  }

  /// The index of person's rule `id`, as long as it is still at `ifRevision`.
  private func current(_ id: UUID, ifRevision: Int) throws(ControlError) -> Int {
    guard let index = rules.firstIndex(where: { $0.id == id }) else { throw .notFound }
    guard rules[index].revision == ifRevision else {
      throw .revisionConflict(current: rules[index].revision)
    }
    return index
  }

  /// Makes every change, or none, on `actor`'s request, recording `client` as what it claimed to
  /// be: a change that cannot be made, such as one
  /// that would duplicate a rule or names a rule changed meanwhile, throws and leaves the rules,
  /// the mode, the filter and the audit log as they were. Returns what each change acted on, in
  /// order: the rule it added or updated, the rule as it was removed, the mode it set or the filter
  /// state it left; and the audit entry recording each. An update keeps the rule's id, origin,
  /// author and date and raises its revision by one. A pause ends `minutes` after `now`, in whole
  /// seconds. With `applyImport`, which makes only new rules, the only code that changes the rules
  /// and the mode, and with `endPause` the filter.
  package mutating func apply(
    _ changes: [AuthorizedChange], by actor: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) throws(ControlError) -> (made: [AppliedChange], auditIDs: [UUID]) {
    try apply(
      changes, by: actor.auditActor(claiming: client), approving: nil, at: now, newID: newID)
  }

  /// `apply`, recorded as `approveProposal` of `proposalID` when it is set.
  private mutating func apply(
    _ changes: [AuthorizedChange], by actor: AuditActor, approving proposalID: UUID?, at now: Date,
    newID: () -> UUID
  ) throws(ControlError) -> (made: [AppliedChange], auditIDs: [UUID]) {
    let next = try making(changes, at: now, newID: newID)
    rules = next.state.rules
    builtIn = next.state.builtIn
    mode = next.state.mode
    filter = next.state.filter
    agentAccess = next.state.agentAccess
    agentNarrowAllow = next.state.agentNarrowAllow
    let auditIDs = zip(changes, next.touched).map { authorized, made in
      let (change, touched) = made
      var entry = AuditEntry(
        id: newID(), at: now, actor: actor,
        action: proposalID == nil ? change.auditAction : .approveProposal, result: .applied,
        proposalID: proposalID)
      if proposalID == nil, let reason = authorized.reason { entry.reason = .known(reason) }
      switch touched {
      case .added(let rule):
        entry.ruleID = rule.id
        entry.after = rule
      case .removed(let rule):
        entry.ruleID = rule.id
        entry.before = rule
      case .updated(let before, let after):
        entry.ruleID = after.id
        entry.before = before
        entry.after = after
      case .mode(let before, let after):
        entry.beforeMode = .known(before)
        entry.afterMode = .known(after)
      case .filter(let before, let after):
        entry.beforeFilter = .known(before)
        entry.afterFilter = .known(after)
      case .agentAccess(let before, let after):
        entry.beforeAgentAccess = .known(before)
        entry.afterAgentAccess = .known(after)
      case .agentNarrowAllow(let before, let after):
        entry.beforeAgentNarrowAllow = .known(before)
        entry.afterAgentNarrowAllow = .known(after)
      }
      return record(entry)
    }
    return (next.touched.map(\.made.applied), auditIDs)
  }

  /// What one change did: the rule, the mode or the filter before and after it.
  private enum Touched {
    case added(Rule)
    case removed(Rule)
    case updated(before: Rule, after: Rule)
    case mode(before: OperationMode, after: OperationMode)
    case filter(before: FilterState, after: FilterState)
    case agentAccess(before: AgentAccess, after: AgentAccess)
    case agentNarrowAllow(before: AgentNarrowAllow, after: AgentNarrowAllow)

    var applied: AppliedChange {
      switch self {
      case .added(let rule), .removed(let rule), .updated(_, let rule): .rule(rule)
      case .mode(_, let after): .mode(after)
      case .filter(_, let after): .filter(after)
      case .agentAccess(_, let after): .agentAccess(after)
      case .agentNarrowAllow(_, let after): .agentNarrowAllow(after)
      }
    }
  }

  /// The state once every change is made, and what each did, worked out on a copy that is gone
  /// when this returns, so the audit log is appended to in place afterwards. Throws, without
  /// changing anything, when a change cannot be made.
  private func making(_ changes: [AuthorizedChange], at now: Date, newID: () -> UUID)
    throws(ControlError) -> (state: PolicyState, touched: [(change: PolicyChange, made: Touched)])
  {
    var next = self
    var touched: [(change: PolicyChange, made: Touched)] = []
    for authorized in changes {
      try next.check(authorized.change, at: now)
      switch authorized.change {
      case .addRule(let new):
        let rule = Rule(
          id: newID(), definition: new.definition, lifetime: new.lifetime, enabled: new.enabled,
          origin: authorized.origin, notes: new.notes, createdBy: authorized.createdBy,
          createdAt: now)
        next.rules.append(rule)
        touched.append((authorized.change, .added(rule)))
      case .removeRule(let id, let ifRevision):
        let removed = next.rules.remove(at: try next.current(id, ifRevision: ifRevision))
        touched.append((authorized.change, .removed(removed)))
      case .updateRule(let id, let ifRevision, let set):
        if next.builtIn.contains(id) {
          // `check` has let through only a switch of a rule at `ifRevision`.
          let before = try next.currentRule(id, ifRevision: ifRevision)
          next.builtIn.setEnabled(set.enabled ?? before.enabled, of: id)
          guard let after = next.builtIn.rule(id: id) else { throw .unavailable }
          touched.append((authorized.change, .updated(before: before, after: after)))
          continue
        }
        let index = try next.current(id, ifRevision: ifRevision)
        let before = next.rules[index]
        var updated = set.applied(to: before)
        updated.revision += 1
        next.rules[index] = updated
        touched.append((authorized.change, .updated(before: before, after: updated)))
      case .setMode(let mode):
        touched.append((authorized.change, .mode(before: next.mode, after: mode)))
        next.mode = mode
      case .pauseFilter(let minutes):
        let paused = FilterState.paused(
          until: now.wholeSeconds + TimeInterval(minutes) * 60)
        touched.append((authorized.change, .filter(before: next.filter, after: paused)))
        next.filter = paused
      case .resumeFilter:
        touched.append((authorized.change, .filter(before: next.filter, after: .running)))
        next.filter = .running
      case .setAgentAccess(let access):
        touched.append((authorized.change, .agentAccess(before: next.agentAccess, after: access)))
        next.agentAccess = access
      case .setAgentNarrowAllow(let setting):
        touched.append(
          (authorized.change, .agentNarrowAllow(before: next.agentNarrowAllow, after: setting)))
        next.agentNarrowAllow = setting
      }
    }
    return (next, touched)
  }

  /// Files `change` as a pending proposal from `requester`, waiting `Proposal.lifetime`, and
  /// records it with `client` as what the requester claimed to be.
  package mutating func file(
    _ change: PolicyChange, rationale: String, by requester: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) -> (proposal: ProposalRecord, auditID: UUID) {
    let proposal = file(
      [change], origin: nil, rationale: rationale, by: requester, at: now, newID: newID)
    let auditID = record(
      AuditEntry(
        id: newID(), at: now, actor: requester.auditActor(claiming: client),
        action: change.auditAction, result: .proposed, ruleID: change.ruleID,
        proposalID: proposal.id))
    return (proposal, auditID)
  }

  /// Files the new rules of an import as one pending proposal from `requester`, whose rules have
  /// origin `import` once a person approves it, and records the import once, with how many rules
  /// it holds and how many entries were `skipped`.
  package mutating func fileImport(
    _ changes: [PolicyChange], skipped: Int, rationale: String, by requester: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) -> (proposal: ProposalRecord, auditID: UUID) {
    let proposal = file(
      changes, origin: .import, rationale: rationale, by: requester, at: now, newID: newID)
    var entry = AuditEntry(
      id: newID(), at: now, actor: requester.auditActor(claiming: client), action: .importRules,
      result: .proposed, proposalID: proposal.id)
    entry.added = changes.count
    entry.skipped = skipped
    return (proposal, record(entry))
  }

  private mutating func file(
    _ changes: [PolicyChange], origin: RuleOrigin?, rationale: String, by requester: Caller,
    at now: Date, newID: () -> UUID
  ) -> ProposalRecord {
    let proposal = ProposalRecord(
      id: newID(), changes: changes, rationale: rationale, requester: requester, origin: origin,
      createdAt: now, expiresAt: now.wholeSeconds + Proposal.lifetime)
    proposals.append(proposal)
    return proposal
  }

  /// Makes every new rule of an import, or none, on `actor`'s request, and records the import
  /// once, with how many rules it made and how many entries were `skipped`; or throws, as `apply`
  /// does, and changes nothing. Returns the rules made, in order, and the audit entry's id.
  package mutating func applyImport(
    _ changes: [AuthorizedChange], skipped: Int, by actor: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) throws(ControlError) -> (rules: [Rule], auditID: UUID) {
    let next = try making(changes, at: now, newID: newID)
    var made: [Rule] = []
    for (_, touched) in next.touched {
      // An import holds only new rules; answering beats crashing if that ever changes.
      guard case .added(let rule) = touched else { throw .unavailable }
      made.append(rule)
    }
    rules = next.state.rules
    var entry = AuditEntry(
      id: newID(), at: now, actor: actor.auditActor(claiming: client), action: .importRules,
      result: .applied)
    entry.added = made.count
    entry.skipped = skipped
    return (made, record(entry))
  }

  /// Records that the gate refused `caller` an import of `added` new rules with `skipped`
  /// entries; nothing else changes.
  package mutating func recordImportRefusal(
    added: Int, skipped: Int, by caller: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) {
    var entry = AuditEntry(
      id: newID(), at: now, actor: caller.auditActor(claiming: client), action: .importRules,
      result: .refused)
    entry.added = added
    entry.skipped = skipped
    record(entry)
  }

  /// Records `caller`'s answer to `alert` as one `answerAlert` entry, and makes the rule it names:
  /// `authorized` when the answer makes one, which is added with its id and provenance as any
  /// `addRule`. `existing` is the rule that has the answer's definition already, which the entry
  /// names and nothing makes again. An answer that makes no rule, `once`, changes no rule but is
  /// recorded all the same: it is the person's decision. Throws, changing nothing, when the rule
  /// cannot be made. Returns the rule the answer made or found, and the entry's id.
  package mutating func answerAlert(
    _ alert: ConnectionAlert, with choice: AlertChoice, presenceChecked: Bool,
    authorized: AuthorizedChange?, existing: Rule?, by caller: Caller,
    claiming client: ClaimedClient?, at now: Date, newID: () -> UUID
  ) throws(ControlError) -> (rule: Rule?, auditID: UUID) {
    var made = existing
    var next: PolicyState?
    if let authorized {
      let result = try making([authorized], at: now, newID: newID)
      next = result.state
      guard case .added(let rule)? = result.touched.first?.made else { throw .unavailable }
      made = rule
    }
    if let next { rules = next.rules }
    var entry = AuditEntry(
      id: newID(), at: now, actor: caller.auditActor(claiming: client), action: .answerAlert,
      result: .applied)
    entry.ruleID = made?.id
    if authorized != nil { entry.after = made }
    entry.answered = AnsweredAlert(alert: alert, choice: choice, presenceChecked: presenceChecked)
    return (made, record(entry))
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

  /// Records that `caller`, which claimed to be `client`, was refused a write call named `action`
  /// for reaching the write limit; nothing else changes.
  package mutating func recordRateLimit(
    of action: AuditAction, by caller: Caller, claiming client: ClaimedClient?, at now: Date,
    newID: () -> UUID
  ) {
    record(
      AuditEntry(
        id: newID(), at: now, actor: caller.auditActor(claiming: client), action: action,
        result: .rateLimited))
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
    let rules = applied.made.compactMap { made -> Rule? in
      if case .rule(let rule) = made { rule } else { nil }
    }
    // A proposal always holds a change; if one ever holds none, its approval is still recorded.
    let auditID =
      applied.auditIDs.first
      ?? record(
        AuditEntry(
          id: newID(), at: now, actor: actor, action: .approveProposal, result: .applied,
          proposalID: id))
    resolve(index, as: .approved, by: approver, at: now)
    return ProposalResolution(proposal: proposals[index].proposal, rules: rules, auditID: auditID)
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

  /// Marks a pause whose end is at or before `now` as running, recording it as done by the
  /// service itself in `serviceSession`.
  mutating func endPause(at now: Date, serviceSession: UUID, newID: () -> UUID) {
    guard case .paused = filter, filter.asOf(now) == .running else { return }
    record(
      AuditEntry(
        id: newID(), at: now, actor: .service(session: serviceSession), action: .expirePause,
        result: .expired, beforeFilter: filter, afterFilter: .running))
    filter = .running
  }

  /// Removes every rule of the lifetimes in `ended` for which `matches` holds, recording each as
  /// done by the service itself in `serviceSession`: `removeRule` with the result `expired`, the
  /// rule as it was in `before`. Returns how many it removed. Built-in rules are `forever` and
  /// never go.
  @discardableResult
  mutating func endRules(
    lasting ended: Set<RuleLifetime>, where matches: (Rule) -> Bool, at now: Date,
    serviceSession: UUID, newID: () -> UUID
  ) -> Int {
    let going = rules.filter { ended.contains($0.lifetime) && matches($0) }
    guard !going.isEmpty else { return 0 }
    let ids = Set(going.map(\.id))
    rules.removeAll { ids.contains($0.id) }
    for rule in going {
      record(
        AuditEntry(
          id: newID(), at: now, actor: .service(session: serviceSession), action: .removeRule,
          result: .expired, ruleID: rule.id, before: rule))
    }
    return going.count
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

  /// Appends `entry` and returns its id.
  @discardableResult
  private mutating func record(_ entry: AuditEntry) -> UUID {
    audit.append(entry)
    return entry.id
  }

  // MARK: Persistence

  /// Replaces the rules and proposals with what a store holds, and the mode and the filter when it
  /// holds them.
  mutating func adopt(_ stored: StoredPolicy) {
    rules = stored.rules
    builtIn.adopt(stored.builtInSwitches)
    proposals = stored.proposals
    if let stored = stored.mode { mode = stored }
    if let stored = stored.filter { filter = stored }
    if let stored = stored.agentAccess { agentAccess = stored }
    if let stored = stored.agentNarrowAllow { agentNarrowAllow = stored }
  }

  /// What a service that cannot load its store answers from: no rules, no proposals, `alert` mode,
  /// agent access off and `degraded` health. Recorded nowhere: a degraded service saves nothing.
  /// Agent access fails closed: the store may hold it off, and nothing here can tell.
  mutating func degrade() {
    adopt(StoredPolicy())
    mode = .alert
    agentAccess = .off
    agentNarrowAllow = .off
    extensionHealth = .degraded
  }

  /// What the store needs to keep to go from `earlier` to this state: rules and proposals compared
  /// by id, and the audit entries appended since. Only for a state made from `earlier` by the
  /// mutating methods above, which never remove a proposal or an audit entry.
  func changes(since earlier: PolicyState) -> PolicyCommit {
    let earlierRules = Dictionary(earlier.rules.map { ($0.id, $0) }) { first, _ in first }
    let ruleIDs = Set(rules.map(\.id))
    let earlierProposals = Dictionary(earlier.proposals.map { ($0.id, $0) }) { first, _ in first }
    return PolicyCommit(
      addedRules: rules.filter { earlierRules[$0.id] == nil },
      updatedRules: rules.filter { rule in earlierRules[rule.id].map { $0 != rule } ?? false },
      removedRuleIDs: earlier.rules.map(\.id).filter { !ruleIDs.contains($0) },
      addedProposals: proposals.filter { earlierProposals[$0.id] == nil },
      updatedProposals: proposals.filter { proposal in
        earlierProposals[proposal.id].map { $0 != proposal } ?? false
      },
      appendedAudit: Array(audit.dropFirst(earlier.audit.count)),
      mode: mode == earlier.mode ? nil : mode, filter: filter == earlier.filter ? nil : filter,
      agentAccess: agentAccess == earlier.agentAccess ? nil : agentAccess,
      agentNarrowAllow: agentNarrowAllow == earlier.agentNarrowAllow ? nil : agentNarrowAllow,
      builtInSwitches: builtIn == earlier.builtIn ? nil : builtIn.stored)
  }

  /// Drops the entries recorded since the last commit, once the store kept or refused them.
  mutating func forgetAudit() {
    audit = []
  }
}

extension PolicyChange {
  /// How the audit log names a request for this change.
  fileprivate var auditAction: AuditAction {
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
}

/// What one applied change acted on: the rule it added or updated, or the rule as it was removed;
/// the mode it set; the filter state it left; the agent access it set; or the setting for narrow allows it set.
package enum AppliedChange: Hashable, Sendable {
  case rule(Rule)
  case mode(OperationMode)
  case filter(FilterState)
  case agentAccess(AgentAccess)
  case agentNarrowAllow(AgentNarrowAllow)
}

/// A proposal as the service keeps it: the wire `Proposal` and who asked, whose role decides the
/// provenance of the rules approving it makes.
public struct ProposalRecord: Identifiable, Hashable, Sendable {
  public let id: UUID
  public let changes: [PolicyChange]
  public let rationale: String
  public let requester: Caller
  /// The `origin` of the rules approving it makes, such as `import`; nil for the requester's own,
  /// `agent` below editor and `user` from it.
  public let origin: RuleOrigin?
  /// Whole seconds.
  public let createdAt: Date
  /// Whole seconds.
  public let expiresAt: Date
  public internal(set) var status: ProposalStatus
  public internal(set) var resolvedBy: String?
  public internal(set) var resolvedAt: Date?

  public init(
    id: UUID, changes: [PolicyChange], rationale: String, requester: Caller,
    origin: RuleOrigin? = nil, createdAt: Date, expiresAt: Date, status: ProposalStatus = .pending,
    resolvedBy: String? = nil, resolvedAt: Date? = nil
  ) {
    self.id = id
    self.changes = changes
    self.rationale = rationale
    self.requester = requester
    self.origin = origin
    self.createdAt = createdAt.wholeSeconds
    self.expiresAt = expiresAt.wholeSeconds
    self.status = status
    self.resolvedBy = resolvedBy
    self.resolvedAt = resolvedAt?.wholeSeconds
  }

  /// The record as it stands at `now`: a pending proposal whose `expiresAt` has come is expired,
  /// even while the service could not record that because the store refused it.
  func asOf(_ now: Date) -> ProposalRecord {
    guard status == .pending, expiresAt <= now else { return self }
    var expired = self
    expired.status = .expired
    return expired
  }

  /// The proposal as the Control API answers with it.
  public var proposal: Proposal {
    Proposal(
      id: id, changes: changes, rationale: rationale, requestedBy: requester.identity.name,
      status: status,
      createdAt: createdAt, expiresAt: expiresAt, resolvedBy: resolvedBy, resolvedAt: resolvedAt)
  }
}
