import Foundation

/// The app's waits for a change to the alerts, and whether the app is there to answer them, with
/// no clock and no locks.
///
/// The app asks "tell me when the alerts are past revision `n`" and gets the answer at once if
/// they already are, or when they change, or after `longest`. Its answer is the revision, never
/// the alerts: it lists them through the Control API. Each wait is answered exactly once: by a
/// change, by its own end or by being pushed out by a newer one; the caller keeps the replies and
/// answers whatever this hands back, once.
///
/// The app counts as connected while a wait is parked, and for `grace` after the last sign of it,
/// so the pause between one wait ending and the next starting is no gap. Only the endpoint the
/// system admits the app's own code to feeds it, and no other peer can: so while it holds, a
/// person's app is running and can answer.
public struct AlertWaits: Sendable {
  /// The longest a wait is parked before it is answered with the revision it has.
  public static let longest: Duration = .seconds(25)
  /// The most waits parked at once; a newer one pushes the oldest out. A client sends one at a
  /// time, so more means a restarted app whose old wait has not noticed yet.
  public static let maximumParked = 4
  /// How long after the last sign of the app it counts as connected.
  public static let grace: TimeInterval = 10

  /// What starting a wait comes to.
  public enum Start: Hashable, Sendable {
    /// Answer now with this revision: the alerts are not at the revision the app named.
    case answerNow(Int)
    /// Parked; `evicted` is the oldest wait pushed out, to answer with the current revision.
    case parked(evicted: UUID?)
  }

  /// Changes by one whenever what the app lists changed. It starts at zero; the app's first
  /// wait names a revision below it and so is answered at once.
  public private(set) var revision = 0
  private var parked: [UUID] = []
  private var lastSeen: Date?

  public init() {}

  public var parkedCount: Int { parked.count }

  /// Whether an app is connected to answer alerts at `now`.
  public func isAppConnected(at now: Date) -> Bool {
    if !parked.isEmpty { return true }
    guard let lastSeen else { return false }
    return now.timeIntervalSince(lastSeen) < Self.grace
  }

  /// The app, named `id` for this wait, asks to hear of a change past revision `since`. A revision
  /// that is not the current one, higher too (the extension started again), is answered at once.
  public mutating func wait(since: Int, id: UUID, at now: Date) -> Start {
    lastSeen = now
    guard since == revision else { return .answerNow(revision) }
    parked.append(id)
    guard parked.count > Self.maximumParked else { return .parked(evicted: nil) }
    return .parked(evicted: parked.removeFirst())
  }

  /// The alerts changed: the new revision, and every parked wait, to answer with it.
  public mutating func changed(at now: Date) -> (revision: Int, release: [UUID]) {
    revision += 1
    defer { parked = [] }
    if !parked.isEmpty { lastSeen = now }
    return (revision, parked)
  }

  /// A wait ended by itself: its time ran out, or its connection did. The revision to answer it
  /// with when it was still parked, else nil, as another way answered it first. `stillThere` is
  /// false when the connection ended, which forgets the app: a connection that is gone answers
  /// nothing, and flows are no longer held for it.
  public mutating func end(_ id: UUID, at now: Date, stillThere: Bool) -> Int? {
    guard let index = parked.firstIndex(of: id) else { return nil }
    parked.remove(at: index)
    lastSeen = stillThere ? now : nil
    return revision
  }
}
