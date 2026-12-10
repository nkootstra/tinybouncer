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
/// asked about once its lookup answers, off the flow's thread. While enforcing, such a flow is
/// decided at once as an unidentified program when no rule names a process, and allowed
/// (`noIdentityInTime`) when one does. The queue holds at most `pendingCapacity` lookups and drops the oldest
/// when full, so a burst of new processes cannot grow memory or a backlog. Lookups stop at the
/// kernel's check (`kernelOnly`), reading the kernel's copy of the signature before the file's:
/// nothing on disk is hashed.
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
  /// Integration point: nothing in the extension runs a `PolicyService` yet. The host that does
  /// passes `publish: { FlowMonitor.shared.policy.publish(FlowPolicy(snapshot: $0.snapshot,
  /// storeUnavailable: $0.storeIssue != nil)) }` to the service's initializer; nothing else.
  let policy = PolicySnapshotHolder()

  private struct Pending: Sendable {
    var sequence: UInt64
    var token: AuditToken
    var record: FlowRecord
    var facts: FlowFacts
    var hostname: String?
    var remote: String?
  }

  private struct State {
    var flows = RecentFlows()
    var pending = DropOldestQueue<Pending>(capacity: FlowMonitor.pendingCapacity)
    var draining = false
    /// Failure kinds already logged as errors; bounded like the counters.
    var reportedFailures: Set<String> = []
    /// Whether a flow was allowed because the policy service could not read its store, which is
    /// logged once as an error.
    var reportedStoreUnavailable = false
  }

  private let resolver = CodeResolver()
  private let state = Mutex(State())
  private let worker = DispatchQueue(label: "com.tinybouncer.flow-identity", qos: .utility)
  private let logger = Logger(subsystem: "com.tinybouncer", category: "flow")

  /// Decides a new flow and records it; returns the verdict to give it at once. `record` holds
  /// what the system told about the flow, `facts` the same for the rules, `token` the flow's source
  /// app audit token, and `developmentDrops` what the development filter decided.
  func decide(
    _ record: FlowRecord, facts: FlowFacts, token: AuditToken?, developmentDrops: Bool,
    hostname: String?, remote: String?
  ) -> FlowVerdict {
    let (policy, stage) = self.policy.current
    var record = record
    let known: ProcessIdentity?
    if let token {
      let cached = resolver.cached(token)
      record.identity = cached.map(FlowIdentity.init) ?? .pending
      known = cached.map(ProcessIdentity.init)
    } else {
      record.identity = .noToken
      known = .unidentified
    }
    if let known {
      record.policy = PolicyOutcome.decide(
        facts.connection(by: known), policy: policy, stage: stage, at: record.time)
    } else if stage == .enforce {
      record.policy =
        policy.map { !$0.storeUnavailable && $0.snapshot.namesProcesses } == true
        ? .allowed(.noIdentityInTime, stage: stage)
        : PolicyOutcome.decide(
          facts.connection(by: .unidentified), policy: policy, stage: stage, at: record.time)
    }
    let drops = stage == .enforce ? record.policy?.drops == true : developmentDrops
    record.verdict = drops ? .drop : .allow
    observe(record, facts: facts, token: token, hostname: hostname, remote: remote)
    return record.verdict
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
          sequence: sequence, token: token, record: record, facts: facts, hostname: hostname,
          remote: remote))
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
    if let dropped {
      // Asking the rules again is not the flow thread's work.
      worker.async {
        var skipped = dropped
        skipped.record.identity = .skipped
        self.settleDeferred(&skipped, process: .unidentified)
        self.log(skipped.record, hostname: skipped.hostname, remote: skipped.remote, level: .info)
      }
    }
  }

  /// Asks the rules about a flow decided before its identity was known, once it is or will not be:
  /// recorded only, as the flow kept the development filter's verdict. Off the flow's thread, and
  /// outside the lock the flow's thread takes.
  private func settleDeferred(_ pending: inout Pending, process: ProcessIdentity) {
    guard pending.record.policy == nil else { return }
    let outcome = PolicyOutcome.decide(
      pending.facts.connection(by: process), policy: policy.current.policy, stage: .shadow,
      at: pending.record.time)
    pending.record.policy = outcome
    let sequence = pending.sequence
    state.withLock { $0.flows.settle(sequence, policy: outcome) }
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
      settleDeferred(&next, process: ProcessIdentity(resolution))
      let record = next.record
      let firstOfItsKind = state.withLock { state in
        state.flows.complete(
          next.sequence, identity: record.identity, lookupMicroseconds: microseconds)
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
    let line = FlowLine.text(record) + (details.map { " " + $0.text } ?? "")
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
