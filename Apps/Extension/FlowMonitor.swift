import ControlAPI
import ExtensionLogic
import Foundation
import Identity
import IdentityResolver
import Synchronization
import TinyBouncerCore
import os

/// Decides each new flow from the published rules, finds out who opens it and keeps the most
/// recent flows.
///
/// `decide` runs on the flow's thread and returns at once: it reads the policy from `policy`, the
/// identity cache, and asks the rules once (`PolicyOutcome.decide`). In the `shadow` stage the
/// development filter's verdict is the one returned and the rules' verdict is only recorded; in
/// `enforce` the rules' verdict is returned and the development filter is retired. An answer the
/// identity cache already holds is used at once; anything else is queued and looked up on one
/// background queue, one at a time. While shadowing, a flow whose identity was not cached is
/// asked about once its lookup answers, off the flow's thread, and never held. While enforcing,
/// such a flow is decided at once as an unidentified program when no rule names a process; when
/// one does, the flow is held (`hold`, the system's pause verdict) and resumed with the rules'
/// verdict once the lookup answers, or decided as an unidentified program after
/// `FlowPause.timeout`. It is allowed unasked (`noIdentityInTime`) when its lookup is dropped from
/// a full queue or `FlowPause.capacity` flows are held already, both counted (`overflow=`) with
/// the first logged as an error, and when the filter stops. A lookup that failed or found no
/// identity decides the flow as an unidentified program, matched by the rules for any program
/// only. The queue holds at most `pendingCapacity` lookups and drops the oldest when full, so a
/// burst of new processes cannot grow memory or a backlog. Lookups stop at the
/// kernel's check (`kernelOnly`), reading the kernel's copy of the signature before the file's:
/// nothing on disk is hashed.
///
/// In `enforce`, a flow the rules answer `ask` for is held on an alert, in a second pool
/// (`AlertHold`), when an app is connected to answer (`AlertLink`) and its program is identified;
/// the person's answer resumes it (`alertAnswered`), and so does the end of its wait, which allows
/// it (`AlertPolicy.onNoAnswer`). Every other `ask` is allowed and its line says why
/// (`PolicyReason.noAppToAsk`, `askNotHeld`); while shadowing nothing is held.
///
/// One line per flow goes to the log, category `flow`: when the cache answered at debug level,
/// otherwise at info level when the lookup finishes. The first failure of each kind is also logged
/// once as an error, so a sandbox refusal stands out. A line whose lookup ran adds its traces
/// (`FlowLine.lookup`): the path that answered, each path's step times, the step and status that
/// made it fall back, the step that failed, the pid and the executable's place and file name, all
/// public; a lookup that gave no identity adds the executable's whole path (`file=`), private, as a
/// folder can name a person.
final class FlowMonitor: Sendable {
  static let shared = FlowMonitor()

  static let pendingCapacity = 64

  /// What flows are decided from. Empty until the policy service publishes, which allows every
  /// flow and logs `reason=noPolicy`.
  ///
  /// Integration point: the extension's one `PolicyService` (`ServiceHost.makeService`) is given
  /// `publish: ServiceHost.publishToFilter`, which publishes here; nothing else does.
  let policy = PolicySnapshotHolder()

  /// What to give a new flow now.
  enum Answer {
    case verdict(FlowVerdict)
    /// Pause it: the monitor calls the `resume` it was given exactly once, with the verdict.
    case hold
  }

  /// A flow held for its identity: its record, and how to resume it.
  private struct Held: Sendable {
    var sequence: UInt64
    var facts: FlowFacts
    /// When the flow was held, which its resume waits at least `resumeDelay` after.
    var heldAt: DispatchTime
    var resume: @Sendable (FlowVerdict) -> Void
  }

  private struct Pending: Sendable {
    var sequence: UInt64
    /// The flow's id while it is held for this lookup.
    var heldID: UUID?
    var token: AuditToken
    var record: FlowRecord
    var facts: FlowFacts
    var hostname: String?
    var remote: String?
  }

  private struct State {
    var flows = RecentFlows(since: Date())
    var pending = DropOldestQueue<Pending>(capacity: FlowMonitor.pendingCapacity)
    var draining = false
    /// Failure kinds already logged as errors; bounded like the counters.
    var reportedFailures: Set<String> = []
    /// Whether a flow was allowed because the policy service could not read its store, which is
    /// logged once as an error.
    var reportedStoreUnavailable = false
    /// Whether a flow was allowed without its identity because too many waited for it, which is
    /// logged once as an error.
    var reportedOverflow = false
    var held = PausedFlows<UUID, Held>()
    /// Flows held for a person's answer, and the alerts they wait on.
    var asked = AlertHold<Held>()
    /// What the policy service has been told of the alerts.
    var registry = AlertRegistry()
  }

  private let resolver = CodeResolver()
  private let state = Mutex(State())
  private let worker = DispatchQueue(label: "com.tinybouncer.flow-identity", qos: .utility)
  /// Where held flows are let go at their timeout or when their lookup is dropped; never the
  /// lookup queue, which may be busy for as long as the timeout.
  private let release = DispatchQueue(label: "com.tinybouncer.flow-hold", qos: .userInitiated)
  private let logger = Logger(subsystem: "com.tinybouncer", category: "flow")

  /// Decides a new flow and records it; returns what to give it at once. `record` holds what the
  /// system told about the flow, `facts` the same for the rules, `token` the flow's source app
  /// audit token, and `developmentDrops` what the development filter decided. `resume` resumes the
  /// flow `flowID` with a verdict after `hold`; nil when the flow cannot be paused.
  func decide(
    _ record: FlowRecord, facts: FlowFacts, token: AuditToken?, developmentDrops: Bool,
    hostname: String?, remote: String?, flowID: UUID,
    resume: (@Sendable (FlowVerdict) -> Void)?
  ) -> Answer {
    let (policy, stage) = self.policy.current
    var record = record
    let cached = token.flatMap { resolver.cached($0) }
    if let token, let cached {
      record.identity = FlowIdentity(cached)
      record.executablePath = FlowRecord.cut(
        Self.executablePath(cached, token: token), to: FlowRecord.pathLimit)
      // Unsigned code is named by its path; read only when a rule could name it.
      let path =
        ProcessIdentity.needsExecutablePath(cached) && policy?.needsProgram(at: record.time) == true
        ? try? token.executablePath().get() : nil
      let process = ProcessIdentity(cached, executablePath: path)
      let outcome = PolicyOutcome.decide(
        facts, by: process, risky: ProgramRisk.isRisky(cached), policy: policy, stage: stage,
        at: record.time)
      switch ask(
        record, outcome, facts: facts, process: process, flowID: flowID, resume: resume,
        hostname: hostname, remote: remote)
      {
      case .held: return .hold
      case .allowedAndRecorded: return .verdict(.allow)
      case .decided(let outcome): record.policy = outcome
      }
    } else if token == nil {
      record.identity = .noToken
      let outcome = PolicyOutcome.decide(
        facts, by: .unidentified, policy: policy, stage: stage, at: record.time)
      record.policy = Self.unasked(outcome, appConnected: AlertLink.shared.isAppConnected)
    } else if stage == .enforce {
      // Not cached. When a rule names a program, wait for the lookup if the flow can be held;
      // otherwise the program does not matter, or the flow is allowed without it.
      record.identity = .pending
      if policy?.needsProgram(at: record.time) == true,
        let token, let resume,
        hold(
          record, facts: facts, token: token, hostname: hostname, remote: remote, flowID: flowID,
          resume: resume)
      {
        return .hold
      }
      record.policy = PolicyOutcome.decideUnlooked(
        facts, policy: policy, stage: stage, at: record.time)
    }
    // While shadowing, a flow whose identity is not cached is asked about once the lookup answers.
    let drops = stage == .enforce ? record.policy?.drops == true : developmentDrops
    record.verdict = drops ? .drop : .allow
    observe(record, facts: facts, token: token, hostname: hostname, remote: remote)
    return .verdict(record.verdict)
  }

  /// Holds a flow whose identity is not cached, queues its lookup and starts its timeout; false
  /// when it cannot be held, and nothing was recorded.
  private func hold(
    _ record: FlowRecord, facts: FlowFacts, token: AuditToken, hostname: String?,
    remote: String?, flowID: UUID, resume: @escaping @Sendable (FlowVerdict) -> Void
  ) -> Bool {
    let (held, full, dropped, startDraining) = state.withLock { state in
      guard !state.held.isStopped else { return (false, false, nil as Pending?, false) }
      guard state.held.count < state.held.capacity else {
        state.flows.countNotHeld()
        return (false, true, nil as Pending?, false)
      }
      let sequence = state.flows.add(record)
      _ = state.held.hold(
        Held(sequence: sequence, facts: facts, heldAt: .now(), resume: resume), as: flowID)
      state.flows.countHeld()
      let dropped = state.pending.push(
        Pending(
          sequence: sequence, heldID: flowID, token: token, record: record, facts: facts,
          hostname: hostname, remote: remote))
      if let dropped {
        state.flows.complete(dropped.sequence, identity: .skipped, lookupMicroseconds: nil)
      }
      let startDraining = !state.draining
      state.draining = true
      return (true, false, dropped, startDraining)
    }
    guard held else {
      if full { reportOverflow() }
      return false
    }
    release.asyncAfter(deadline: .now() + FlowMonitor.timeout) {
      self.letGo(flowID, because: .timeout)
    }
    if startDraining {
      worker.async { self.drain() }
    }
    if let dropped { skip(dropped) }
    return true
  }

  /// `FlowPause.timeout` for a dispatch deadline.
  private static let timeout = DispatchTimeInterval.milliseconds(
    Int(
      FlowPause.timeout.components.seconds * 1000
        + FlowPause.timeout.components.attoseconds / 1_000_000_000_000_000))

  /// Lets a held flow go without its lookup's answer, if it is still held. After the timeout the
  /// rules decide it as an unidentified program, so a deny that names no process still drops it;
  /// for the queue overflowing it is allowed without asking them, as the stop does.
  private func letGo(_ id: UUID, because cause: UnansweredCause) {
    let taken = state.withLock { state -> Held? in
      state.held.take(id)
    }
    guard let taken else { return }
    let outcome: PolicyOutcome =
      cause == .timeout
      ? PolicyOutcome.decide(
        taken.facts, by: nil, policy: policy.current.policy, stage: .enforce, at: Date())
      : .allowed(.noIdentityInTime, stage: .enforce)
    let verdict: FlowVerdict = outcome.drops ? .drop : .allow
    state.withLock { state in
      state.flows.settle(taken.sequence, policy: outcome, verdict: verdict)
      state.flows.countResumedWithoutAnswer(cause)
    }
    resume(taken, with: verdict)
    if cause == .overflow { reportOverflow() }
  }

  /// Logs, the first time only, that a flow was allowed without its identity because too many
  /// waited for it; `overflow=` in the counters counts each.
  private func reportOverflow() {
    guard
      state.withLock({ state in
        defer { state.reportedOverflow = true }
        return !state.reportedOverflow
      })
    else { return }
    logger.error(
      "A flow was allowed without its identity: more than \(FlowMonitor.pendingCapacity) lookups were pending or \(FlowPause.capacity) flows held (reason=noIdentityInTime); later ones are only counted (overflow=)"
    )
  }

  /// The least time between holding a flow and resuming it. Resuming a flow that is not paused is
  /// invalid, and the system may count the flow paused only once `handleNewFlow` has returned the
  /// pause verdict, which a lookup answered from the cache could otherwise beat. A heuristic: it
  /// makes a resume before the pause unlikely, not impossible.
  private static let resumeDelay = DispatchTimeInterval.milliseconds(5)

  /// Resumes a held flow on `release`, the one queue every resume but the stop's runs on, no
  /// sooner than `resumeDelay` after it was held.
  private func resume(_ held: Held, with verdict: FlowVerdict) {
    release.asyncAfter(deadline: held.heldAt + Self.resumeDelay) { held.resume(verdict) }
  }

  /// Lets flows be held again, as when the filter starts after it stopped; any still held from
  /// before are allowed first.
  func start() {
    let taken = state.withLock { state in
      let taken = Self.letGoAll(&state)
      state.held = PausedFlows()
      state.asked = AlertHold()
      return taken
    }
    for held in taken { held.resume(.allow) }
    AlertLink.shared.changed()
  }

  /// Allows every held flow, at once, and holds none from now on: the filter is stopping.
  func stop() {
    let taken = state.withLock { Self.letGoAll(&$0) }
    for held in taken { held.resume(.allow) }
    AlertLink.shared.changed()
  }

  /// Takes every held flow, recorded as allowed for `stopped`, and holds none from now on.
  private static func letGoAll(_ state: inout State) -> [Held] {
    let taken = state.held.stop() + state.asked.stop()
    for held in taken {
      state.flows.settle(
        held.sequence, policy: .allowed(.stopped, stage: .enforce), verdict: .allow)
      state.flows.countResumedWithoutAnswer(.stop)
    }
    return taken
  }

  /// Records a decided flow. Returns at once.
  private func observe(
    _ record: FlowRecord, facts: FlowFacts, token: AuditToken?, hostname: String?, remote: String?
  ) {
    guard let token, record.identity == .pending else {
      state.withLock { _ = $0.flows.add(record) }
      log(record, hostname: hostname, remote: remote, level: token == nil ? .info : .debug)
      return
    }

    let (dropped, startDraining) = state.withLock { state in
      let sequence = state.flows.add(record)
      let dropped = state.pending.push(
        Pending(
          sequence: sequence, heldID: nil, token: token, record: record, facts: facts,
          hostname: hostname, remote: remote))
      if let dropped {
        state.flows.complete(dropped.sequence, identity: .skipped, lookupMicroseconds: nil)
      }
      let startDraining = !state.draining
      state.draining = true
      return (dropped, startDraining)
    }
    if startDraining {
      worker.async { self.drain() }
    }
    if let dropped { skip(dropped) }
  }

  /// A lookup dropped from the full queue: a held flow is let go at once, and the rest is not the
  /// flow thread's work.
  private func skip(_ dropped: Pending) {
    if let id = dropped.heldID {
      release.async { self.letGo(id, because: .overflow) }
    }
    worker.async {
      var skipped = dropped
      skipped.record.identity = .skipped
      if skipped.heldID == nil {
        self.settleDeferred(&skipped, process: nil, looked: false)
      } else {
        skipped.record.policy = .allowed(.noIdentityInTime, stage: .enforce)
      }
      self.log(skipped.record, hostname: skipped.hostname, remote: skipped.remote, level: .info)
    }
  }

  /// Asks the rules about a flow decided before its identity was known, once it is or will not be:
  /// recorded only, as the flow kept the development filter's verdict. Off the flow's thread, and
  /// outside the lock the flow's thread takes.
  private func settleDeferred(
    _ pending: inout Pending, process: ProcessIdentity?, risky: Bool = false, looked: Bool = true
  ) {
    guard pending.record.policy == nil else { return }
    let outcome =
      looked
      ? PolicyOutcome.decide(
        pending.facts, by: process, risky: risky, policy: policy.current.policy, stage: .shadow,
        at: pending.record.time)
      : PolicyOutcome.decideUnlooked(
        pending.facts, policy: policy.current.policy, stage: .shadow, at: pending.record.time)
    pending.record.policy = outcome
    let sequence = pending.sequence
    state.withLock { $0.flows.settle(sequence, policy: outcome) }
  }

  /// Resumes a held flow with the rules' verdict now that its lookup answered, unless the timeout
  /// or the stop let it go first. The rules are asked outside the lock the flow thread takes.
  private func resumeHeld(
    _ id: UUID, _ pending: inout Pending, process: ProcessIdentity?, risky: Bool
  ) {
    var outcome = PolicyOutcome.decide(
      pending.facts, by: process, risky: risky, policy: policy.current.policy, stage: .enforce,
      at: pending.record.time)
    // A flow the rules ask about goes from this pool to the one for answers under one lock, with
    // no resume between, and keeps the time it was first held.
    let decision = AskDecision.decide(
      outcome, appConnected: AlertLink.shared.isAppConnected, canResume: true,
      identified: Self.isIdentified(process))
    if case .unasked(let reason) = decision { outcome = outcome.with(reason: reason) }
    let connection = process.flatMap { pending.facts.connection(by: $0, risky: risky) }
    let socketProtocol = pending.facts.socketProtocol
    let time = pending.record.time
    let moved = decision == .hold && connection != nil
    if decision == .hold, !moved { outcome = outcome.with(reason: .askNotHeld) }
    let verdict: FlowVerdict = outcome.drops ? .drop : .allow
    let (taken, heldAt) = state.withLock { state -> (Held?, DispatchTime?) in
      guard let held = state.held.take(id) else { return (nil, nil) }
      if moved, let connection {
        switch state.asked.hold(held, as: id, connection: connection, at: time, newID: UUID()) {
        case .held: return (nil, held.heldAt)
        case .notHeld: outcome = outcome.with(reason: .askNotHeld)
        }
      }
      state.flows.settle(held.sequence, policy: outcome, verdict: verdict)
      return (held, nil)
    }
    pending.record.policy = outcome
    if let heldAt {
      startWait(of: id, heldAt: heldAt, socketProtocol: socketProtocol)
      AlertLink.shared.changed()
    } else if let taken {
      pending.record.verdict = verdict
      resume(taken, with: verdict)
    } else {
      pending.record.policy = .allowed(.noIdentityInTime, stage: .enforce)
    }
  }

  // MARK: Flows held for a person's answer

  /// What `ask` made of a flow.
  private enum Asked {
    /// The flow is held for an answer; the monitor resumes it exactly once.
    case held
    /// The flow is decided now, by this outcome, and the caller records it.
    case decided(PolicyOutcome)
    /// The flow was recorded and logged here, allowed: it could not be held after all.
    case allowedAndRecorded
  }

  /// A program the rules can be told to name: a code ID or an executable path.
  private static func isIdentified(_ process: ProcessIdentity?) -> Bool {
    process.map { $0.codeID != nil || $0.path != nil } ?? false
  }

  /// The outcome of a flow that cannot be asked about: an `ask` becomes the reason it was not.
  private static func unasked(_ outcome: PolicyOutcome, appConnected: Bool) -> PolicyOutcome {
    switch AskDecision.decide(
      outcome, appConnected: appConnected, canResume: false, identified: false)
    {
    case .unasked(let reason): outcome.with(reason: reason)
    case .notAsked, .wouldAsk, .hold: outcome
    }
  }

  /// A flow whose rules said `ask`, in the `enforce` stage with an app connected to answer and
  /// the program identified, is held on an alert; anything else is decided by `outcome`, an
  /// `ask` that was not put to anyone carrying the reason (`PolicyReason.noAppToAsk`,
  /// `askNotHeld`). The flow is allowed in every such case. While shadowing nothing is held:
  /// the line says what would have been asked (`reason=ask`).
  private func ask(
    _ record: FlowRecord, _ outcome: PolicyOutcome, facts: FlowFacts, process: ProcessIdentity?,
    flowID: UUID, resume: (@Sendable (FlowVerdict) -> Void)?, hostname: String?, remote: String?
  ) -> Asked {
    let decision = AskDecision.decide(
      outcome, appConnected: AlertLink.shared.isAppConnected, canResume: resume != nil,
      identified: Self.isIdentified(process))
    switch decision {
    case .notAsked, .wouldAsk: return .decided(outcome)
    case .unasked(let reason): return .decided(outcome.with(reason: reason))
    case .hold: break
    }
    guard let process, let resume, let connection = facts.connection(by: process) else {
      return .decided(outcome.with(reason: .askNotHeld))
    }
    var record = record
    record.policy = nil
    let held = Held(sequence: 0, facts: facts, heldAt: .now(), resume: resume)
    let isHeld = state.withLock { state -> Bool in
      let sequence = state.flows.add(record)
      var held = held
      held.sequence = sequence
      switch state.asked.hold(
        held, as: flowID, connection: connection, at: record.time, newID: UUID())
      {
      case .held:
        state.flows.countHeld()
        return true
      case .notHeld:
        state.flows.settle(
          sequence, policy: outcome.with(reason: .askNotHeld), verdict: .allow)
        return false
      }
    }
    guard isHeld else {
      record.policy = outcome.with(reason: .askNotHeld)
      record.verdict = .allow
      log(record, hostname: hostname, remote: remote, level: .info)
      return .allowedAndRecorded
    }
    startWait(of: flowID, heldAt: held.heldAt, socketProtocol: facts.socketProtocol)
    AlertLink.shared.changed()
    return .held
  }

  /// Lets a flow held for an answer go, allowed (`AlertPolicy.onNoAnswer`), when its wait ends.
  private func startWait(of flowID: UUID, heldAt: DispatchTime, socketProtocol: Int32) {
    let wait = AlertPolicy.wait(for: socketProtocol)
    let seconds = wait.components.seconds
    release.asyncAfter(deadline: heldAt + .seconds(Int(seconds))) {
      self.letGoUnanswered(flowID)
    }
  }

  /// Resumes a flow nobody answered for, if it is still held: allowed and logged.
  private func letGoUnanswered(_ flowID: UUID) {
    let taken = state.withLock { state -> Held? in
      guard let held = state.asked.leave(flowID, at: Date()) else { return nil }
      state.flows.settle(
        held.sequence, policy: .allowed(.noAnswer, stage: .enforce),
        verdict: AlertPolicy.onNoAnswer)
      state.flows.countResumedWithoutAnswer(.timeout)
      return held
    }
    guard let taken else { return }
    resume(taken, with: AlertPolicy.onNoAnswer)
    AlertLink.shared.changed()
  }

  /// The person answered alert `outcome.alertID`; the rule it made, if any, is published already.
  /// Resumes every flow held on it with the person's verdict. Runs on the policy service, so it
  /// only takes the lock and hands the resumes to `release`.
  func alertAnswered(_ outcome: AlertOutcome) {
    let policy = PolicyOutcome.answered(outcome.verdict, rule: outcome.rule?.id)
    let verdict: FlowVerdict = outcome.verdict == .deny ? .drop : .allow
    let taken = state.withLock { state -> [Held] in
      let taken = state.asked.answered(outcome.alertID)
      for held in taken { state.flows.settle(held.sequence, policy: policy, verdict: verdict) }
      return taken
    }
    for held in taken { resume(held, with: verdict) }
    AlertLink.shared.changed()
  }

  /// What the service has to be told so its alerts match the board's, remembered as told.
  func alertPlan() -> AlertRegistry.Plan {
    state.withLock { state in state.registry.plan(for: state.asked.alerts) }
  }

  /// The recent flows and counters, for the app.
  func snapshot() -> FlowSnapshot {
    state.withLock { $0.flows.snapshot }
  }

  /// Looks up pending flows until none is left.
  private func drain() {
    let clock = ContinuousClock()
    while true {
      let next = state.withLock { state -> Pending? in
        guard let next = state.pending.pop() else {
          state.draining = false
          return nil
        }
        return next
      }
      guard var next else { return }

      // A process that opened several flows at once queued each of them; the first lookup fills
      // the cache for the rest, which are cache hits, not lookups, and are not timed.
      let cached = resolver.cached(next.token)
      let start = clock.now
      let (resolution, attempts) =
        cached.map { ($0, nil) } ?? resolver.resolveTraced(next.token, verifying: .kernelOnly)
      let microseconds = cached == nil ? Self.microseconds(start.duration(to: clock.now)) : nil
      let details = attempts.map {
        Self.details($0, resolution: resolution, token: next.token)
      }

      next.record.identity = FlowIdentity(resolution)
      next.record.lookupMicroseconds = microseconds
      let shownPath = Self.executablePath(resolution, token: next.token)
      let path =
        ProcessIdentity.needsExecutablePath(resolution)
        ? try? next.token.executablePath().get() : nil
      let process = ProcessIdentity(resolution, executablePath: path)
      let risky = ProgramRisk.isRisky(resolution)
      if let id = next.heldID {
        resumeHeld(id, &next, process: process, risky: risky)
      } else {
        settleDeferred(&next, process: process, risky: risky)
      }
      let record = next.record
      let firstOfItsKind = state.withLock { state in
        state.flows.complete(
          next.sequence, identity: record.identity, lookupMicroseconds: microseconds,
          executablePath: shownPath)
        guard let failure = Self.failureKey(record.identity),
          state.reportedFailures.count < FlowCounters.maximumFailureKeys,
          state.reportedFailures.insert(failure).inserted
        else { return nil as String? }
        return failure
      }
      if let firstOfItsKind {
        logger.error(
          "Identity lookup failed: \(firstOfItsKind, privacy: .public) \(details?.text ?? "", privacy: .public); later ones are logged at info level"
        )
      }
      log(
        record, hostname: next.hostname, remote: next.remote, details: details,
        level: cached == nil ? .info : .debug)
    }
  }

  /// The executable's path for the Activity page, kept in memory only: the one the identity gave,
  /// else the one read from the token, nil when neither is readable.
  private static func executablePath(_ resolution: Resolution, token: AuditToken) -> String? {
    if case .resolved(let identity, _) = resolution, let path = identity.executablePath {
      return path
    }
    return try? token.executablePath().get()
  }

  /// The public part of a lookup's details and, when it gave no identity, the executable's path
  /// for the private part.
  private struct Details {
    var text: String
    var path: String?
  }

  /// Where the lookup that made `attempts` spent its time, and which executable it was about: from
  /// the identity when it gave one, otherwise read from the token, which the sandbox may refuse
  /// too.
  private static func details(
    _ attempts: [LookupTrace], resolution: Resolution, token: AuditToken
  ) -> Details {
    let executable: Result<String, ExecutablePathError>
    var failed = true
    if case .resolved(let identity, _) = resolution, let path = identity.executablePath {
      executable = .success(path)
      failed = false
    } else {
      executable = token.executablePath()
    }
    let path = failed ? (try? executable.get()).map(FlowLine.path) : nil
    return Details(
      text: FlowLine.lookup(attempts, pid: token.fields.pid, executable: executable), path: path)
  }

  private func log(
    _ record: FlowRecord, hostname: String?, remote: String?, details: Details? = nil,
    level: OSLogType
  ) {
    if record.policy?.reason == .storeUnavailable,
      state.withLock({ state in
        defer { state.reportedStoreUnavailable = true }
        return !state.reportedStoreUnavailable
      })
    {
      logger.error(
        "The policy service cannot read its store: every flow is allowed until it can (reason=storeUnavailable)"
      )
    }
    let line =
      FlowLine.text(record) + (details.map { " " + $0.text } ?? "")
      + (FlowLine.policy(record).map { " " + $0 } ?? "")
    if let path = details?.path {
      logger.log(
        level: level,
        "\(line, privacy: .public) host=\(hostname ?? "none", privacy: .private) remote=\(remote ?? "none", privacy: .private) file=\(path, privacy: .private)"
      )
    } else {
      logger.log(
        level: level,
        "\(line, privacy: .public) host=\(hostname ?? "none", privacy: .private) remote=\(remote ?? "none", privacy: .private)"
      )
    }
  }

  /// A process that exited is not a failure worth an error line; it happens all the time.
  private static func failureKey(_ identity: FlowIdentity) -> String? {
    guard case .issue(let label) = identity else { return nil }
    return label
  }

  private static func microseconds(_ duration: Duration) -> Int64 {
    let (seconds, attoseconds) = duration.components
    return seconds * 1_000_000 + attoseconds / 1_000_000_000_000
  }
}
