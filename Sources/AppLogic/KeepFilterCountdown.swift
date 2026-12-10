/// The dead man's switch after the app saves a new filter: unless the person confirms within
/// `window` that the network still works, the app removes the filter by itself.
///
/// A pure state machine; the app passes in the time and carries out the commands it returns. A
/// countdown asks for removal once when it runs out, then again only after a failed removal
/// (`removalFailed(at:)`) or when the app quits before the removal is done. Whether a countdown is open is meant to be saved
/// (`awaitsConfirmation`), so a run that ended without confirming, by a crash or a forced quit,
/// is undone at the next launch (`launched(unconfirmedFromLastRun:)`).
public struct KeepFilterCountdown<Instant: InstantProtocol>: Sendable
where Instant.Duration == Duration, Instant: Sendable {
  /// How long the person has to confirm.
  public static var window: Duration { .seconds(60) }

  /// How long after a failed removal the countdown asks for it again.
  public static var retryDelay: Duration { .seconds(5) }

  public enum Phase: Equatable, Sendable {
    /// No unconfirmed filter.
    case idle
    /// Waiting for "Keep filter" until `deadline`.
    case counting(deadline: Instant)
    /// The person confirmed in time.
    case kept
    /// The removal has been asked for and has not been reported done.
    case removing
    /// The removal failed; it is asked for again at `retryAt`.
    case removalFailed(retryAt: Instant)
  }

  public enum Command: Equatable, Sendable {
    /// Remove the filter configuration from the system.
    case removeFilter
  }

  public private(set) var phase: Phase = .idle

  public init() {}

  /// Whether an unconfirmed filter may be in place, which the app saves so the next launch knows.
  public var awaitsConfirmation: Bool {
    switch phase {
    case .counting, .removing, .removalFailed: true
    case .idle, .kept: false
    }
  }

  /// Whether `tick(at:)` has to be called: while counting, and while a failed removal waits to be
  /// tried again.
  public var needsTicks: Bool {
    switch phase {
    case .counting, .removalFailed: true
    case .idle, .kept, .removing: false
    }
  }

  /// The app has started; `unconfirmedFromLastRun` is the saved `awaitsConfirmation`.
  public mutating func launched(unconfirmedFromLastRun: Bool) -> Command? {
    guard unconfirmedFromLastRun else { return nil }
    phase = .removing
    return .removeFilter
  }

  /// A filter configuration was saved and enabled at `now`; the countdown starts over.
  public mutating func filterSaved(at now: Instant) {
    phase = .counting(deadline: now.advanced(by: Self.window))
  }

  /// The person clicked "Keep filter" at `now`. Too late counts as not clicking.
  public mutating func keep(at now: Instant) -> Command? {
    guard case .counting(let deadline) = phase else { return nil }
    if now < deadline {
      phase = .kept
      return nil
    }
    phase = .removing
    return .removeFilter
  }

  /// The automatic network check (`NetworkCheck`) found the network broken through the filter:
  /// removal is asked for now instead of at the deadline. Nothing outside the countdown.
  public mutating func networkBroken() -> Command? {
    guard case .counting = phase else { return nil }
    phase = .removing
    return .removeFilter
  }

  /// Time passed; call it at least once a second while `needsTicks`.
  public mutating func tick(at now: Instant) -> Command? {
    switch phase {
    case .counting(let deadline) where now >= deadline,
      .removalFailed(let deadline) where now >= deadline:
      phase = .removing
      return .removeFilter
    default:
      return nil
    }
  }

  /// The app is about to quit. Quitting while counting counts as not clicking, and a removal the
  /// countdown asked for is asked for again, so the app waits for it before it quits.
  public mutating func appWillQuit() -> Command? {
    switch phase {
    case .counting, .removing, .removalFailed:
      phase = .removing
      return .removeFilter
    case .idle, .kept:
      return nil
    }
  }

  /// A removal failed at `now`. One the countdown asked for is asked for again after
  /// `retryDelay`; one the person asked for outside it is theirs to try again.
  public mutating func removalFailed(at now: Instant) {
    guard case .removing = phase else { return }
    phase = .removalFailed(retryAt: now.advanced(by: Self.retryDelay))
  }

  /// The filter configuration is gone, removed by the countdown or by the person.
  public mutating func filterRemoved() {
    phase = .idle
  }

  /// Whole seconds left to confirm, rounded up, or nil when not counting.
  public func secondsLeft(at now: Instant) -> Int? {
    guard case .counting(let deadline) = phase else { return nil }
    let left = now.duration(to: deadline)
    guard left > .zero else { return 0 }
    let (seconds, attoseconds) = left.components
    return Int(seconds) + (attoseconds > 0 ? 1 : 0)
  }
}
