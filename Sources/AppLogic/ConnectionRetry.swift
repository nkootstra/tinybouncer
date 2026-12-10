/// When the app checks its connection to the extension again by itself, so the window does not
/// keep an old answer while the extension starts or is replaced.
///
/// It checks again at once when setup reports a change that can bring the extension up
/// (`SetupProgress.asksToReconnect(after:)`) or the window becomes active, and while the extension
/// is believed to serve but did not answer, after 1, 2, 4, 8, 16 and then every 30 seconds while
/// the window is visible. One check at a time; the session keeps its one connection.
public struct ConnectionRetry: Equatable, Sendable {
  /// The longest wait between two checks, in seconds.
  public static let longestWait = 30
  /// The failed checks in a row after which the app says it cannot connect.
  public static let failuresBeforeGivingUp = 5

  /// The checks in a row that found no connection since the last start or answer.
  public private(set) var failures = 0

  public init() {}

  /// Starts over, as after a setup change or the window becoming active.
  public mutating func restart() { failures = 0 }

  /// Notes what a check left.
  public mutating func checked(_ state: ConnectionState) {
    failures = state == .notReached ? failures + 1 : 0
  }

  /// Whether enough checks failed in a row to stop calling it a passing state.
  public var hasGivenUp: Bool { failures >= Self.failuresBeforeGivingUp }

  /// How long to wait before the next check, or nil for none: only while no connection was made,
  /// the extension is believed to serve, and the window is visible.
  public func wait(
    after state: ConnectionState, extensionServes: Bool, windowVisible: Bool
  ) -> Duration? {
    guard state == .notReached, extensionServes, windowVisible else { return nil }
    let doublings = min(max(failures - 1, 0), 5)
    return .seconds(min(1 << doublings, Self.longestWait))
  }
}

extension SetupProgress {
  /// Whether the extension should be serving: it is enabled and the filter is on, which is when
  /// macOS runs it. While it is being replaced the old one runs until the new one starts.
  public var extensionServes: Bool {
    guard case .enabled = extensionState else { return false }
    return filter == .on
  }

  /// What a setup change does to the connection checks.
  public enum ConnectionCheck: Equatable, Sendable {
    /// Check at once and start the backoff over.
    case now
    /// Whether to retry changed: schedule the next retry, or stop.
    case reschedule
    /// Nothing that matters changed, such as a countdown tick: a waiting retry keeps its time.
    case leave
  }

  /// What this setup, coming after `old`, does to the connection checks.
  public func connectionCheck(after old: SetupProgress) -> ConnectionCheck {
    if asksToReconnect(after: old) { return .now }
    return extensionServes == old.extensionServes ? .leave : .reschedule
  }

  /// Whether this setup, coming after `old`, can have brought the extension up, so the app checks
  /// its connection at once: the extension became enabled or finished being replaced, the filter
  /// was saved on, or it was kept.
  public func asksToReconnect(after old: SetupProgress) -> Bool {
    let wasEnabled = if case .enabled = old.extensionState { true } else { false }
    let isEnabled = if case .enabled = extensionState { true } else { false }
    let wasUpdating = if case .updating = old.update { true } else { false }
    return (isEnabled && !wasEnabled) || (wasUpdating && update != old.update)
      || (filter == .on && old.filter != .on)
      || (confirmation == .kept && old.confirmation != .kept)
  }
}
