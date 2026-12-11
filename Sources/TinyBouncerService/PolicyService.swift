import ControlAPI
import Foundation
import TinyBouncerCore

/// The service behind the Control API: reads a request envelope and writes the response envelope.
///
/// The host that receives the bytes, such as the system extension's XPC listener or the in-process
/// fake, decides who the caller is and passes it in as a `Caller`; a request has no say in it.
public actor PolicyService {
  /// The largest request envelope, in bytes, the service reads. Every request today is far
  /// smaller; the cap keeps a hostile caller from making the service parse megabytes.
  public static let maximumRequestSize = 64 * 1024

  /// The session the service records what it does on its own in, such as expiring a proposal:
  /// one per service, so its own entries group together as one connection's do.
  public nonisolated let serviceSession: UUID
  private var state: PolicyState
  private let store: any PolicyStore
  /// Why the store could not be loaded; set, the service runs degraded and never writes to it.
  private let storeIssue: StoreIssue?
  /// Whether the store holds audit entries it cannot read, as loading found or a read met since.
  /// The rest of the policy is in force all the same.
  private var auditIsDamaged: Bool
  private let now: @Sendable () -> Date
  private let newID: @Sendable () -> UUID
  /// How many writes each caller below `editor` made lately. In memory only: a restart of the
  /// service clears it.
  private var writeLimit = WriteLimit()
  /// Where the service hands out what the filter decides from; see `PolicyPublication`.
  private let publish: (@Sendable (PolicyPublication) -> Void)?
  /// The `generation` of the last snapshot published.
  private var generation = 0
  /// The most alerts the service keeps; the extension's board keeps far fewer.
  public static let maximumAlerts = 100
  /// The alerts the extension told the service about and nobody has answered. In memory only: the
  /// flows they hold do not survive a restart either.
  private var alerts: [UUID: ConnectionAlert] = [:]
  /// Told the outcome of each answered alert, after the policy it made is published.
  private var alertAnswered: (@Sendable (AlertOutcome) -> Void)?

  /// A service whose rules, proposals, mode and filter start as `state` holds them, its audit log
  /// as `audit` does, oldest first, all kept in an `InMemoryPolicyStore`, gone with the process.
  ///
  /// - Parameters:
  ///   - now: The clock the service dates what it makes by. Tests pass a fixed one.
  ///   - newID: Where the ids of what the service makes come from. Tests pass a counter.
  ///   - serviceSession: The `session` of the service's own audit entries.
  ///   - publish: Called with the policy the filter decides from: once before the initializer
  ///     returns, then after every committed change to the rules, the mode or the filter, before
  ///     the request that made it is answered. It runs on the service, so it must return at once
  ///     and never call the service.
  public init(
    state: PolicyState,
    audit: [AuditEntry] = [],
    now: @escaping @Sendable () -> Date = { Date() },
    newID: @escaping @Sendable () -> UUID = { UUID() },
    serviceSession: UUID = UUID(),
    publish: (@Sendable (PolicyPublication) -> Void)? = nil
  ) {
    let store = InMemoryPolicyStore(
      StoredPolicy(
        rules: state.rules, proposals: state.proposals, mode: state.mode, filter: state.filter,
        agentAccess: state.agentAccess,
        builtInSwitches: state.builtIn.switches.isEmpty ? nil : state.builtIn.stored),
      audit: audit)
    var state = state
    state.adopt(store.load())
    self.init(
      loaded: state, store: store, now: now, newID: newID, serviceSession: serviceSession,
      publish: publish)
  }

  /// A service that keeps its rules, proposals, audit log, mode and filter in `store`, loading all
  /// but the audit log from it now; it reads the audit log from the store when asked for it. The
  /// rest, such as the active profile, comes from `state`, whose own rules and proposals are
  /// replaced, and whose mode and filter are replaced when the store holds them.
  ///
  /// When the store cannot be loaded, the service runs degraded rather than guess: no rules, no
  /// proposals and no audit log, `alert` mode, so that every connection asks a person instead of
  /// being allowed or denied wholesale, agent access off, since the store may hold it off,
  /// `extensionHealth` `degraded` and `getStatus` naming the issue. Reads answer from that; every write is refused with `storeUnavailable`, and the store
  /// is never written to, so the file stays as it was for a person to look at.
  ///
  /// `publish` is called as for `init(state:audit:now:newID:serviceSession:publish:)`; a degraded
  /// service publishes once, with the store's issue.
  public init(
    state: PolicyState,
    store: sending any PolicyStore,
    now: @escaping @Sendable () -> Date = { Date() },
    newID: @escaping @Sendable () -> UUID = { UUID() },
    serviceSession: UUID = UUID(),
    publish: (@Sendable (PolicyPublication) -> Void)? = nil
  ) {
    var state = state
    let issue: StoreIssue?
    var auditIsDamaged = false
    do {
      let stored = try store.load()
      state.adopt(stored)
      auditIsDamaged = stored.unreadableAuditEntries > 0
      issue = nil
      // Neither lifetime survives a restart: whatever ran the program or the session is gone. Kept
      // in memory even if the store refuses the removal, and tried again at the next start.
      let loaded = state
      state.endRules(
        lasting: [.untilQuit, .untilLogout], where: { _ in true }, at: now(),
        serviceSession: serviceSession, newID: newID)
      let ended = state.changes(since: loaded)
      if !ended.isEmpty { try? store.commit(ended) }
      state.forgetAudit()
    } catch {
      state.degrade()
      issue =
        switch error {
        case .notOurs: .notOurs
        case .newer: .newer
        case .unreadable: .unreadable
        }
    }
    self.init(
      loaded: state, store: store, storeIssue: issue, auditIsDamaged: auditIsDamaged, now: now,
      newID: newID, serviceSession: serviceSession, publish: publish)
  }

  private init(
    loaded state: PolicyState, store: sending any PolicyStore, storeIssue: StoreIssue? = nil,
    auditIsDamaged: Bool = false, now: @escaping @Sendable () -> Date,
    newID: @escaping @Sendable () -> UUID, serviceSession: UUID,
    publish: (@Sendable (PolicyPublication) -> Void)?
  ) {
    self.state = state
    self.store = store
    self.storeIssue = storeIssue
    self.auditIsDamaged = auditIsDamaged
    self.now = now
    self.newID = newID
    self.serviceSession = serviceSession
    self.publish = publish
    publish?(Self.publication(of: state, generation: 0, storeIssue: storeIssue))
  }

  /// What the filter decides from while the service holds `state`.
  private static func publication(
    of state: PolicyState, generation: Int, storeIssue: StoreIssue?
  ) -> PolicyPublication {
    PolicyPublication(
      snapshot: PolicySnapshot(
        rules: state.allRules, activeProfile: state.activeProfile, mode: state.mode,
        filter: state.filter, generation: generation),
      storeIssue: storeIssue)
  }

  /// Answers one encoded `RequestEnvelope` from `caller` with an encoded `ResponseEnvelope`.
  ///
  /// What the envelope's `client` claims is recorded in the audit log beside `caller` and used for
  /// nothing else: not the role, the gate or any cap. Never throws: oversized or unreadable input becomes `invalidRequest`, another API version
  /// becomes `unsupportedVersion`, a call this version does not know becomes `unsupportedCall`,
  /// and a request above the caller's role becomes `notPermitted` before the service looks at its
  /// parameters. While agent access is off, every request from the MCP server is `agentAccessOff`
  /// right after the role check. A write from a caller below `editor` beyond `WriteLimit.maximumWrites` a minute
  /// becomes `rateLimited`, after the role check and before the write gate; it changes nothing,
  /// and only the first such refusal in a minute is recorded in the audit log, so a caller in a
  /// loop cannot push real history out of it.
  public func handle(_ bytes: Data, caller: Caller) -> Data {
    encode(ResponseEnvelope(answer(bytes, caller: caller)))
  }

  private func answer(_ bytes: Data, caller: Caller) -> Result<ControlResponse, ControlError> {
    guard bytes.count <= Self.maximumRequestSize else {
      return .failure(
        .invalidRequest(reason: "The request is larger than \(Self.maximumRequestSize) bytes"))
    }
    let envelope: RequestEnvelope
    do {
      envelope = try JSONDecoder().decode(RequestEnvelope.self, from: bytes)
    } catch let error as ControlError {
      return .failure(error)
    } catch {
      // A fixed reason: decoder messages differ by platform and can echo the caller's input.
      return .failure(
        .invalidRequest(reason: "The request is not a valid Control API request envelope"))
    }
    let request = envelope.request
    guard request.isPermitted(role: caller.role) else {
      return .failure(.notPermitted(requiredRole: .known(request.minimumRole)))
    }
    // Every call, reads and the status included: an agent told `agentAccessOff` knows all the
    // status would add, and a person sees the switch in their own client.
    if caller.identity.kind == .known(.mcp), state.agentAccess == .off {
      return .failure(.agentAccessOff)
    }
    if storeIssue != nil {
      guard !Self.writes(request) else { return .failure(.storeUnavailable) }
      // Nothing to expire and nothing to commit: answered from the empty state, never stored.
      var unchanged = state
      return answer(request, on: &unchanged, from: caller, claiming: envelope.client, at: now())
    }
    // One reading of the clock per request, so everything it makes or expires agrees on the time.
    let now = now()
    if Self.writes(request),
      case .refuse(let retryAt, let retryAfter, let record) = writeLimit.decide(
        for: caller, at: now)
    {
      if record { recordRateLimit(of: request, by: caller, claiming: envelope.client, at: now) }
      return .failure(.rateLimited(retryAt: retryAt, retryAfter: retryAfter))
    }
    // The request works on a copy. What it changed, expired proposals and an ended pause included,
    // reaches the store in one commit before the service adopts the copy and answers. If the store
    // refuses it, the service keeps the state it had, which is what the store still holds: a
    // request that changed something of its own is told nothing was done, and one that only
    // expired proposals or ended a pause, such as a read, is answered again from the state it had,
    // where `ProposalRecord.asOf` and `FilterState.asOf` still treat them as expired and ended. A
    // request that changed nothing never reaches the store. The audit log stays in the store; the
    // copy holds only the entries this request records.
    var next = state
    next.expireProposals(at: now, serviceSession: serviceSession, newID: newID)
    next.endPause(at: now, serviceSession: serviceSession, newID: newID)
    let expired = next
    var result = answer(request, on: &next, from: caller, claiming: envelope.client, at: now)
    let changes = next.changes(since: state)
    if !changes.isEmpty {
      let changedSomethingOfItsOwn = next != expired
      do {
        try store.commit(changes)
        // The audit log was read before this request's own entries, such as an expiry, reached
        // the store; read again, so the answer holds them.
        if case .listAudit(let query) = request { result = listAudit(query) }
      } catch {
        next = state
        result = .failure(.storeUnavailable)
        if !changedSomethingOfItsOwn {
          var unchanged = state
          let again = answer(
            request, on: &unchanged, from: caller, claiming: envelope.client, at: now)
          if unchanged.changes(since: state).isEmpty { result = again }
        }
      }
    }
    next.forgetAudit()
    let decidesDifferently =
      next.rules != state.rules || next.builtIn != state.builtIn || next.mode != state.mode
      || next.filter != state.filter
      || next.activeProfile != state.activeProfile
    state = next
    if decidesDifferently, let publish {
      generation += 1
      publish(Self.publication(of: state, generation: generation, storeIssue: nil))
    }
    // Last, so the held flows are resumed only once the policy that answers the next one of their
    // kind is in force, and only for an answer that was stored.
    if case .success(.answered(let outcome)) = result {
      alerts[outcome.alertID] = nil
      alertAnswered?(outcome)
    }
    return result
  }

  // MARK: Rules that end with a program or a session

  /// Removes the `untilQuit` rules of the program `process` names: those whose process is its code
  /// ID or its path. Called by the extension when the last process running that program has
  /// exited, since the rule is for the program and not for one run of it; a rule for any program
  /// never ends this way. Each removal is recorded as done by the service, committed to the store
  /// and published before this returns. If the store refuses, nothing is removed and the next
  /// call tries again. Returns how many rules ended.
  @discardableResult
  public func programQuit(_ process: ProcessIdentity) -> Int {
    endRules(lasting: [.untilQuit]) { rule in
      switch rule.definition.process {
      case .any: false
      case .codeID(let codeID): process.codeID == codeID
      case .path(let path): process.path == path
      }
    }
  }

  /// Removes every `untilLogout` rule. Called by the extension when the person whose session the
  /// rules were made in logs out. Recorded, committed and published as `programQuit` is.
  @discardableResult
  public func userLoggedOut() -> Int {
    endRules(lasting: [.untilLogout]) { _ in true }
  }

  private func endRules(lasting ended: Set<RuleLifetime>, where matches: (Rule) -> Bool) -> Int {
    guard storeIssue == nil else { return 0 }
    let now = now()
    var next = state
    let count = next.endRules(
      lasting: ended, where: matches, at: now, serviceSession: serviceSession, newID: newID)
    guard count > 0 else { return 0 }
    do {
      try store.commit(next.changes(since: state))
    } catch {
      return 0
    }
    next.forgetAudit()
    state = next
    if let publish {
      generation += 1
      publish(Self.publication(of: state, generation: generation, storeIssue: nil))
    }
    return count
  }

  // MARK: Alerts

  /// Tells the service about an alert the extension holds flows for, or about a change to one it
  /// told it of (its `waiting` count, or that it was missed): replaces the alert with the same id.
  /// Text beyond the caps of `DescribedConnection` and `ConnectionAlert` is cut. Returns false,
  /// keeping nothing, when `maximumAlerts` others are kept.
  ///
  /// The extension calls this when its board opens or changes an alert. Nothing here is a
  /// request: a caller of the Control API cannot make an alert, only answer one.
  @discardableResult
  public func registerAlert(_ alert: ConnectionAlert) -> Bool {
    guard alerts[alert.id] != nil || alerts.count < Self.maximumAlerts else { return false }
    alerts[alert.id] = alert.capped()
    return true
  }

  /// Forgets alert `id`, as when the board dropped it or its flows were all resumed some other
  /// way. A later `answerAlert` for it is `notFound`.
  public func withdrawAlert(_ id: UUID) {
    alerts[id] = nil
  }

  /// Sets what is told of each answered alert: its id, the verdict the held flows get and the rule
  /// made. It is called on the service, after the policy the answer made is published and
  /// stored, so it must return at once and never call the service; the extension resumes the
  /// alert's flows from it, at most once, since the alert is forgotten first.
  public func onAlertAnswered(_ handler: (@Sendable (AlertOutcome) -> Void)?) {
    alertAnswered = handler
  }

  /// The alerts the service knows, oldest first.
  private func listAlerts() -> Result<ControlResponse, ControlError> {
    .success(
      .alerts(
        alerts.values.sorted { ($0.openedAt, $0.id.uuidString) < ($1.openedAt, $1.id.uuidString) }))
  }

  /// Turns the answer into the rule it names from the alert's own facts, makes it through the
  /// write gate on the caller's authority, and records the answer; the caller publishes and then
  /// resumes the flows. The checks run in this order: the alert is there, a broad allow comes
  /// with the claim that the person was checked, the choice can make a rule, the gate allows it,
  /// and the rules have room. A rule that exists already, as when another answer made it, is not
  /// made twice: the answer names it, and the held flows still get the person's verdict.
  private func answerAlert(
    _ id: UUID, with choice: AlertChoice, presenceChecked: Bool, on state: inout PolicyState,
    from caller: Caller, claiming client: ClaimedClient?, at now: Date
  ) -> Result<AlertOutcome, ControlError> {
    guard let alert = alerts[id] else { return .failure(.notFound) }
    if choice.needsPresence && !presenceChecked {
      return .failure(
        .invalidRequest(
          reason: "this answer widens access for long or broadly: the person must be checked "
            + "first, and presenceChecked says it was"))
    }
    let connection = alert.connection
    let made: AlertRule?
    do {
      made = try choice.rule(for: connection, at: now)
    } catch {
      return .failure(.invalidRequest(reason: error.reason))
    }
    var authorized: AuthorizedChange?
    var existing: Rule?
    if let made {
      let change = PolicyChange.addRule(
        NewRule(
          definition: made.definition, lifetime: made.lifetime, enabled: true,
          notes: Self.alertNotes))
      do {
        try state.check(change, at: now)
        switch authorize(
          [change], authority: caller.role, requester: caller, origin: .alert, on: state)
        {
        case .apply(let changes): authorized = changes.first
        // Unreachable while answering needs admin, who may make every change; refused, not made.
        case .propose, .refuse, .protectedRule:
          return .failure(.notPermitted(requiredRole: .known(.admin)))
        }
      } catch {
        guard case .alreadyExists(let ruleID) = error, let rule = state.rule(id: ruleID) else {
          return .failure(error)
        }
        existing = rule
      }
    }
    do {
      let recorded = try state.answerAlert(
        alert, with: choice, presenceChecked: presenceChecked, authorized: authorized,
        existing: existing, by: caller, claiming: client, at: now, newID: newID)
      return .success(
        AlertOutcome(
          alertID: id, verdict: choice.verdict, rule: recorded.rule,
          outrankedBy: recorded.rule.flatMap {
            outranker(of: $0, for: connection, in: state, at: now)
          },
          auditID: recorded.auditID))
    } catch {
      return .failure(error)
    }
  }

  /// The rule that decides `connection` under `state` when it is not `rule`.
  private func outranker(
    of rule: Rule, for connection: ConnectionAttempt, in state: PolicyState, at now: Date
  ) -> UUID? {
    let snapshot = PolicySnapshot(
      rules: state.allRules, activeProfile: state.activeProfile, mode: state.mode,
      filter: state.filter, generation: 0)
    guard case .rule(let decision) = snapshot.evaluate(connection, at: now).reason,
      let winner = decision.winner?.ruleID, winner != rule.id
    else { return nil }
    return winner
  }

  /// What a rule made from an alert says of itself.
  private static let alertNotes = "Answered from a connection alert."

  /// Records that `caller` reached the write limit with `request`, in a commit of its own: the
  /// refusal changes nothing else, not even an expiry that is due. If the store refuses the entry,
  /// the caller is still refused.
  private func recordRateLimit(
    of request: ControlRequest, by caller: Caller, claiming client: ClaimedClient?, at now: Date
  ) {
    guard let action = Self.auditAction(of: request) else { return }
    var next = state
    next.recordRateLimit(of: action, by: caller, claiming: client, at: now, newID: newID)
    try? store.commit(next.changes(since: state))
  }

  /// How the audit log names a write call; nil for a call that is not one. No default case, so a
  /// new call does not compile until it is decided here.
  private static func auditAction(of request: ControlRequest) -> AuditAction? {
    switch request {
    case .getStatus, .getVersion, .getCapabilities, .listRules, .getRule, .listProposals,
      .getProposal, .listAudit, .explainVerdict, .exportRules, .listAlerts:
      nil
    case .addRule: .addRule
    case .removeRule: .removeRule
    case .updateRule: .updateRule
    case .approveProposal: .approveProposal
    case .rejectProposal: .rejectProposal
    case .setMode: .setMode
    case .pauseFilter: .pauseFilter
    case .resumeFilter: .resumeFilter
    case .importRules: .importRules
    case .setAgentAccess: .setAgentAccess
    case .setAgentNarrowAllow: .setAgentNarrowAllow
    case .answerAlert: .answerAlert
    }
  }

  /// Whether `request` asks to change the policy, dry runs included: what a degraded service
  /// refuses and what the write limit counts. No default case, so a new call does not compile until it is decided here.
  private static func writes(_ request: ControlRequest) -> Bool {
    switch request {
    case .getStatus, .getVersion, .getCapabilities, .listRules, .getRule, .listProposals,
      .getProposal, .listAudit, .explainVerdict, .exportRules, .listAlerts:
      false
    case .addRule, .removeRule, .updateRule, .approveProposal, .rejectProposal, .setMode,
      .pauseFilter, .resumeFilter, .importRules, .setAgentAccess, .setAgentNarrowAllow,
      .answerAlert:
      true
    }
  }

  // No default case: a new call does not compile until it is answered here, which is what keeps
  // `getCapabilities` truthful.
  private func answer(
    _ request: ControlRequest, on state: inout PolicyState, from caller: Caller,
    claiming client: ClaimedClient?, at now: Date
  ) -> Result<ControlResponse, ControlError> {
    switch request {
    case .getStatus:
      .success(
        .status(
          FirewallStatus(
            filter: state.filter.asOf(now), mode: state.mode, activeProfile: state.activeProfile,
            extensionHealth: state.extensionHealth, storeIssue: storeIssue,
            agentAccess: state.agentAccess, agentNarrowAllow: state.agentNarrowAllow,
            auditIssue: auditIsDamaged ? .unreadableEntries : nil,
            productVersion: state.productVersion)))
    case .getVersion:
      .success(.version(ServiceVersion(productVersion: state.productVersion)))
    case .getCapabilities:
      .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases))))
    case .listRules(let query):
      .success(.rules(state.allRules.filter(query.passes).sorted(by: Self.listOrder)))
    case .getRule(let id):
      state.rule(id: id).map { .success(.rule($0)) } ?? .failure(.notFound)
    case .addRule(let rule, let rationale, let dryRun):
      write(
        .addRule(rule), on: &state, notes: rule.notes, rationale: rationale, dryRun: dryRun,
        from: caller,
        claiming: client, at: now
      ).map(ControlResponse.change)
    case .removeRule(let id, let ifRevision, let rationale, let dryRun):
      write(
        .removeRule(id: id, ifRevision: ifRevision), on: &state, notes: nil, rationale: rationale,
        dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .updateRule(let id, let ifRevision, let set, let rationale, let dryRun):
      write(
        .updateRule(id: id, ifRevision: ifRevision, set: set), on: &state, notes: set.notes,
        rationale: rationale, dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .listProposals(let query):
      .success(
        .proposals(
          state.proposals.map { $0.asOf(now) }.filter(query.passes).sorted(by: Self.listOrder)
            .map(\.proposal)))
    case .getProposal(let id):
      state.proposals.first { $0.id == id }.map { .success(.proposal($0.asOf(now).proposal)) }
        ?? .failure(.notFound)
    case .approveProposal(let id):
      resolveProposal(id, approve: true, on: &state, by: caller, claiming: client, at: now).map(
        ControlResponse.resolution)
    case .rejectProposal(let id):
      resolveProposal(id, approve: false, on: &state, by: caller, claiming: client, at: now).map(
        ControlResponse.resolution)
    case .listAudit(let query):
      listAudit(query)
    case .setMode(let mode, let rationale, let dryRun):
      write(
        .setMode(mode), on: &state, notes: nil, rationale: rationale, dryRun: dryRun,
        from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .pauseFilter(let minutes, let rationale, let dryRun):
      write(
        .pauseFilter(minutes: minutes), on: &state, notes: nil, rationale: rationale,
        dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .resumeFilter(let rationale, let dryRun):
      write(
        .resumeFilter, on: &state, notes: nil, rationale: rationale, dryRun: dryRun,
        from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .explainVerdict(let connection):
      explain(connection, on: state, at: now)
    case .exportRules:
      exportRules(state.rules, builtInCount: state.builtIn.table.count)
    case .importRules(let file, let rationale, let dryRun):
      importRules(
        file, on: &state, rationale: rationale, dryRun: dryRun, from: caller, claiming: client,
        at: now
      ).map(ControlResponse.imported)
    case .setAgentAccess(let access, let rationale, let dryRun):
      write(
        .setAgentAccess(access), on: &state, notes: nil, rationale: rationale, dryRun: dryRun,
        from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .setAgentNarrowAllow(let setting, let rationale, let dryRun):
      write(
        .setAgentNarrowAllow(setting), on: &state, notes: nil, rationale: rationale,
        dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .listAlerts:
      listAlerts()
    case .answerAlert(let id, let choice, let presenceChecked):
      answerAlert(
        id, with: choice, presenceChecked: presenceChecked, on: &state, from: caller,
        claiming: client, at: now
      ).map(ControlResponse.answered)
    }
  }

  /// Decides `connection` with a snapshot of the policy in force, as the filter would at `now`, and
  /// says why. Reads only: nothing is changed or recorded. A degraded service explains its empty
  /// policy in `alert` mode and names its store issue.
  private func explain(_ connection: DescribedConnection, on state: PolicyState, at now: Date)
    -> Result<ControlResponse, ControlError>
  {
    if let problem = connection.problem { return .failure(.invalidRequest(reason: problem)) }
    let snapshot = PolicySnapshot(
      rules: state.allRules, activeProfile: state.activeProfile, mode: state.mode,
      filter: state.filter, generation: 0)
    return .success(
      .explanation(
        VerdictExplanation(
          snapshot.explain(connection.attempt, at: now), rules: state.allRules, mode: state.mode,
          filter: state.filter.asOf(now), storeIssue: storeIssue)))
  }

  /// Every rule a rules file can hold, as one, and the ids of the rest, oldest first. More rules
  /// than a file holds, which only a store written by another release could give, is
  /// `invalidRequest`: a file is never cut short, since leaving out a deny rule would let its
  /// traffic through wherever the file is imported.
  private func exportRules(_ rules: [Rule], builtInCount: Int) -> Result<
    ControlResponse, ControlError
  > {
    let export = RulesExport(
      exporting: rules.sorted(by: Self.listOrder), builtInCount: builtInCount)
    guard export.file.rules.count <= RulesFile.maximumRules else {
      return .failure(
        .invalidRequest(
          reason: "\(export.file.rules.count) rules; a rules file holds at most "
            + "\(RulesFile.maximumRules)"))
    }
    return .success(.export(export))
  }

  /// Approves or rejects a pending proposal. Approval runs every change through the gate again on
  /// the approver's authority, with the provenance of the caller that asked, and makes all of them
  /// or none: one that cannot be made, such as a rule that exists by now, fails the approval with
  /// its error and leaves the proposal pending, for a person to reject. So does a change to a rule
  /// that was removed or changed since it was proposed: `notFound` or `revisionConflict`.
  private func resolveProposal(
    _ id: UUID, approve: Bool, on state: inout PolicyState, by caller: Caller,
    claiming client: ClaimedClient?, at now: Date
  ) -> Result<ProposalResolution, ControlError> {
    // As of `now`: a proposal whose time has come is expired even when the store could not record
    // it yet.
    guard let record = state.proposals.first(where: { $0.id == id })?.asOf(now) else {
      return .failure(.notFound)
    }
    guard record.status == .pending else {
      return .failure(.notPending(status: .known(record.status)))
    }
    do {
      guard approve else {
        return .success(
          try state.reject(id, by: caller, claiming: client, at: now, newID: newID))
      }
      let authorized: [AuthorizedChange]
      switch authorize(
        record.changes, authority: caller.role, requester: record.requester,
        origin: record.origin, on: state)
      {
      case .apply(let changes): authorized = changes
      // Unreachable while approving needs editor, who may make every change; refused, not made.
      case .propose: return .failure(.notPermitted(requiredRole: .known(.editor)))
      case .refuse(let role): return .failure(.notPermitted(requiredRole: .known(role)))
      case .protectedRule: return .failure(PolicyState.builtInRefusal)
      }
      return .success(
        try state.approve(
          id, authorized: authorized, by: caller, claiming: client, at: now, newID: newID))
    } catch {
      return .failure(error)
    }
  }

  /// Makes the change or files it as a proposal, as the gate decides; a dry run stops short of
  /// either. Checks run in the same order with or without `dryRun`, so a dry run fails exactly
  /// when the real call would: the caps on the caller's text, then what makes the change
  /// impossible (`PolicyState.check`), then the gate, then the cap on pending proposals.
  private func write(
    _ change: PolicyChange, on state: inout PolicyState, notes: String?, rationale: String,
    dryRun: Bool, from caller: Caller,
    claiming client: ClaimedClient?, at now: Date
  ) -> Result<ChangeOutcome, ControlError> {
    if let refusal = notes.flatMap({
      Self.refusal(ofLength: $0, "notes", atMost: NewRule.maximumNotesLength)
    })
      ?? Self.refusal(ofLength: rationale, "rationale", atMost: Proposal.maximumRationaleLength)
    {
      return .failure(refusal)
    }
    do {
      try state.check(change, at: now)
    } catch {
      return .failure(error)
    }
    switch authorize(change, authority: caller.role, requester: caller, on: state, at: now) {
    case .refuse(let role):
      // Reached by an agent switching a built-in rule: refused, not proposed, and recorded, as
      // every refusal of the gate is.
      if !dryRun {
        state.recordRefusal(of: change, by: caller, claiming: client, at: now, newID: newID)
      }
      return .failure(.notPermitted(requiredRole: .known(role)))
    case .protectedRule:
      // `PolicyState.check` has refused it already; the gate says so again.
      return .failure(PolicyState.builtInRefusal)
    case .apply(let authorized):
      if dryRun { return .success(.wouldApply(effect(of: change, on: state))) }
      do {
        // One change acts on exactly one thing; answering beats crashing if that ever changes.
        let applied = try state.apply(
          [authorized], by: caller, claiming: client, at: now, newID: newID)
        guard let made = applied.made.first, let auditID = applied.auditIDs.first else {
          return .failure(.unavailable)
        }
        return switch made {
        case .rule(let rule): .success(.applied(rule, auditID: auditID))
        case .mode(let mode): .success(.applied(mode: mode, auditID: auditID))
        case .filter(let filter): .success(.applied(filter: filter, auditID: auditID))
        case .agentAccess(let access): .success(.applied(agentAccess: access, auditID: auditID))
        case .agentNarrowAllow(let setting):
          .success(.applied(agentNarrowAllow: setting, auditID: auditID))
        }
      } catch {
        return .failure(error)
      }
    case .propose:
      guard
        state.proposals.count(where: { $0.asOf(now).status == .pending }) < Proposal.maximumPending
      else {
        return .failure(.tooManyProposals)
      }
      if dryRun { return .success(.wouldPropose(effect(of: change, on: state))) }
      let filed = state.file(
        change, rationale: rationale, by: caller, claiming: client, at: now, newID: newID)
      return .success(.proposed(filed.proposal.proposal, auditID: filed.auditID))
    }
  }

  /// Adds the new rules of `file` as one unit through the gate, or files them as one proposal; a
  /// dry run stops short of either. Checks run in the same order with or without `dryRun`: the
  /// caps on the caller's text and each entry's notes, then the entries against the rules and
  /// each other, then that something is new and fits, then the gate, then the cap on pending
  /// proposals.
  private func importRules(
    _ file: RulesFile, on state: inout PolicyState, rationale: String, dryRun: Bool,
    from caller: Caller, claiming client: ClaimedClient?, at now: Date
  ) -> Result<ImportOutcome, ControlError> {
    if let refusal = Self.refusal(
      ofLength: rationale, "rationale", atMost: Proposal.maximumRationaleLength)
    {
      return .failure(refusal)
    }
    for (index, entry) in file.rules.enumerated() {
      if let refusal = Self.refusal(
        ofLength: entry.notes, "rules[\(index)].notes", atMost: NewRule.maximumNotesLength)
      {
        return .failure(refusal)
      }
    }
    let changes: [PolicyChange]
    let skipped: Int
    do {
      (changes, skipped) = try Self.newRules(in: file, beside: state.allRules)
    } catch {
      return .failure(error)
    }
    guard !changes.isEmpty else {
      return .failure(
        .invalidRequest(
          reason: file.rules.isEmpty
            ? "the file holds no rules"
            : "nothing to import: every rule in the file is there already"))
    }
    guard state.rules.count + changes.count <= PolicyState.maximumRules else {
      return .failure(
        .invalidRequest(
          reason: "the firewall keeps at most \(PolicyState.maximumRules) rules: it has "
            + "\(state.rules.count) and the file adds \(changes.count)"))
    }
    let effect = effect(of: changes, on: state)
    switch authorize(
      changes, authority: caller.role, requester: caller, origin: .import, on: state)
    {
    case .protectedRule:
      // An import holds only new rules; answering beats crashing if that ever changes.
      return .failure(PolicyState.builtInRefusal)
    case .refuse(let role):
      // Unreachable while importing needs agent and the gate refuses only below it; recorded, as
      // every refusal of the gate is, should that change.
      if !dryRun {
        state.recordImportRefusal(
          added: changes.count, skipped: skipped, by: caller, claiming: client, at: now,
          newID: newID)
      }
      return .failure(.notPermitted(requiredRole: .known(role)))
    case .apply(let authorized):
      if dryRun {
        return .success(.wouldApply(effect, added: changes.count, skipped: skipped))
      }
      do {
        let applied = try state.applyImport(
          authorized, skipped: skipped, by: caller, claiming: client, at: now, newID: newID)
        return .success(.applied(applied.rules, skipped: skipped, auditID: applied.auditID))
      } catch {
        return .failure(error)
      }
    case .propose:
      guard
        state.proposals.count(where: { $0.asOf(now).status == .pending }) < Proposal.maximumPending
      else {
        return .failure(.tooManyProposals)
      }
      if dryRun {
        return .success(.wouldPropose(effect, added: changes.count, skipped: skipped))
      }
      let filed = state.fileImport(
        changes, skipped: skipped, rationale: rationale, by: caller, claiming: client, at: now,
        newID: newID)
      return .success(.proposed(filed.proposal.proposal, skipped: skipped, auditID: filed.auditID))
    }
  }

  /// The entries of `file` to add as new rules, in order, and how many were skipped because a rule
  /// in `rules`, a built-in rule among them, or an earlier entry, has the same definition, lifetime and enabled state. Throws
  /// `alreadyExists` for an entry whose definition a rule has with another lifetime or enabled
  /// state, as `addRule` would, and `invalidRequest` for two such entries in the file: an import
  /// never changes a rule, and which entry to keep is not the service's guess.
  private static func newRules(in file: RulesFile, beside rules: [Rule]) throws(ControlError)
    -> (changes: [PolicyChange], skipped: Int)
  {
    var existing: [RuleDefinition: Rule] = [:]
    for rule in rules where existing[rule.definition] == nil {
      existing[rule.definition] = rule
    }
    var earlier: [RuleDefinition: (index: Int, rule: NewRule)] = [:]
    var changes: [PolicyChange] = []
    var skipped = 0
    for (index, entry) in file.rules.enumerated() {
      let new = NewRule(
        definition: entry.definition, lifetime: entry.lifetime.ruleLifetime,
        enabled: entry.enabled, notes: entry.notes)
      if let rule = existing[new.definition] {
        guard rule.lifetime == new.lifetime, rule.enabled == new.enabled else {
          throw .alreadyExists(ruleID: rule.id)
        }
        skipped += 1
      } else if let first = earlier[new.definition] {
        guard first.rule.lifetime == new.lifetime, first.rule.enabled == new.enabled else {
          throw .invalidRequest(
            reason: "rules[\(first.index)] and rules[\(index)] have the same definition but "
              + "another lifetime or enabled state")
        }
        skipped += 1
      } else {
        earlier[new.definition] = (index, new)
        changes.append(.addRule(new))
      }
    }
    return (changes, skipped)
  }

  /// Newest first, read from the store: the reverse of the order entries were recorded in, which a
  /// clock set back cannot disturb. Entries the store cannot read are counted in the answer, never
  /// left out silently, and from then on `getStatus` reports them. A degraded service has no audit
  /// log to read; a store that cannot be read at all is `storeUnavailable`, and a `before` naming
  /// no entry it holds is `notFound`.
  private func listAudit(_ query: AuditQuery) -> Result<ControlResponse, ControlError> {
    let limit = query.limit ?? AuditQuery.defaultLimit
    guard (1...AuditQuery.maximumLimit).contains(limit) else {
      return .failure(
        .invalidRequest(reason: "limit must be from 1 to \(AuditQuery.maximumLimit)"))
    }
    guard storeIssue == nil else { return .success(.audit([])) }
    do {
      guard let page = try store.audit(matching: query, limit: limit) else {
        return .failure(.notFound)
      }
      if page.unreadable > 0 { auditIsDamaged = true }
      return .success(
        .audit(
          page.entries,
          page: AuditPage(
            nextBefore: page.nextBefore, unreadable: page.unreadable > 0 ? page.unreadable : nil)))
    } catch {
      return .failure(.storeUnavailable)
    }
  }

  /// `invalidRequest` when `text` holds more than `maximum` Unicode scalars, the unit JSON Schema's
  /// `maxLength` counts.
  private static func refusal(ofLength text: String, _ field: String, atMost maximum: Int)
    -> ControlError?
  {
    guard text.unicodeScalars.count > maximum else { return nil }
    return .invalidRequest(reason: "\(field) may hold at most \(maximum) characters")
  }

  /// `listRules` and `listProposals` answer oldest first; items created in the same second go by
  /// id, so the same items always come back in the same order.
  private static func listOrder<Item: Identifiable<UUID>>(_ lhs: Item, _ rhs: Item) -> Bool
  where Item: Dated {
    if lhs.createdAt != rhs.createdAt { return lhs.createdAt < rhs.createdAt }
    return lhs.id.uuidString < rhs.id.uuidString
  }

  private func encode(_ envelope: ResponseEnvelope) -> Data {
    do {
      return try JSONEncoder().encode(envelope)
    } catch {
      // Unreachable with today's types; answering beats crashing the process that filters traffic.
      return Data(#"{"apiVersion":\#(ControlAPI.apiVersion),"error":{"code":"unavailable"}}"#.utf8)
    }
  }
}

extension AlertChoiceError {
  fileprivate var reason: String {
    switch self {
    case .unidentifiedProgram:
      "the program is not identified, so the answer could only say any program; answer once"
    case .noDomain: "the connection has no name with a registrable domain"
    case .noHost: "the connection has neither a name nor an address"
    case .hoursOutOfRange: "hours must be from 1 to \(AlertDuration.maximumHours)"
    }
  }
}

extension ConnectionAlert {
  /// The alert with the text the extension passes on cut to what the wire allows.
  fileprivate func capped() -> ConnectionAlert {
    var alert = self
    func cut(_ text: String, _ maximum: Int) -> String {
      String(String.UnicodeScalarView(text.unicodeScalars.prefix(maximum)))
    }
    alert.hostname = hostname.map { cut($0, DescribedConnection.maximumHostnameLength) }
    alert.path = path.map { cut($0, DescribedConnection.maximumProcessLength) }
    alert.issues = issues.prefix(Self.maximumIssues).map { cut($0, Self.maximumIssueLength) }
    alert.places = max(places, 1)
    alert.waiting = max(waiting, 0)
    alert.missedFlows = max(missedFlows, 0)
    return alert
  }
}

extension RuleQuery {
  fileprivate func passes(_ rule: Rule) -> Bool {
    (action.map { $0 == rule.definition.action } ?? true)
      && (origin.map { $0 == rule.origin } ?? true)
      && (enabled.map { $0 == rule.enabled } ?? true)
  }
}

/// What `listOrder` sorts by besides the id.
private protocol Dated {
  var createdAt: Date { get }
}

extension Rule: Dated {}
extension ProposalRecord: Dated {}

extension ProposalQuery {
  fileprivate func passes(_ proposal: ProposalRecord) -> Bool {
    status.map { $0 == proposal.status } ?? true
  }
}
