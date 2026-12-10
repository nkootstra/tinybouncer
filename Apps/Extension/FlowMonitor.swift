import ExtensionLogic
import Foundation
import Identity
import IdentityResolver
import Synchronization
import os

/// Finds out who opens each flow and keeps the most recent flows, without ever holding up or
/// changing a verdict.
///
/// The filter decides first and hands the decided flow to `observe`. An answer the identity cache
/// already holds is recorded at once; anything else is queued and looked up on one background
/// queue, one at a time. The queue holds at most `pendingCapacity` lookups and drops the oldest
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

  private struct Pending: Sendable {
    var sequence: UInt64
    var token: AuditToken
    var record: FlowRecord
    var hostname: String?
    var remote: String?
  }

  private struct State {
    var flows = RecentFlows()
    var pending = DropOldestQueue<Pending>(capacity: FlowMonitor.pendingCapacity)
    var draining = false
    /// Failure kinds already logged as errors; bounded like the counters.
    var reportedFailures: Set<String> = []
  }

  private let resolver = CodeResolver()
  private let state = Mutex(State())
  private let worker = DispatchQueue(label: "com.tinybouncer.flow-identity", qos: .utility)
  private let logger = Logger(subsystem: "com.tinybouncer", category: "flow")

  /// Records a decided flow; `token` is the flow's source app audit token. Returns at once.
  func observe(_ record: FlowRecord, token: AuditToken?, hostname: String?, remote: String?) {
    var record = record
    guard let token else {
      record.identity = .noToken
      state.withLock { _ = $0.flows.add(record) }
      log(record, hostname: hostname, remote: remote, level: .info)
      return
    }
    if let cached = resolver.cached(token) {
      record.identity = FlowIdentity(cached)
      state.withLock { _ = $0.flows.add(record) }
      log(record, hostname: hostname, remote: remote, level: .debug)
      return
    }

    record.identity = .pending
    let (dropped, startDraining) = state.withLock { state in
      let sequence = state.flows.add(record)
      let dropped = state.pending.push(
        Pending(
          sequence: sequence, token: token, record: record, hostname: hostname, remote: remote))
      if let dropped {
        state.flows.complete(dropped.sequence, identity: .skipped, lookupMicroseconds: nil)
      }
      let startDraining = !state.draining
      state.draining = true
      return (dropped, startDraining)
    }
    if var skipped = dropped?.record {
      skipped.identity = .skipped
      log(skipped, hostname: dropped?.hostname, remote: dropped?.remote, level: .info)
    }
    if startDraining {
      worker.async { self.drain() }
    }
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
      guard let next else { return }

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

      var record = next.record
      record.identity = FlowIdentity(resolution)
      record.lookupMicroseconds = microseconds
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
