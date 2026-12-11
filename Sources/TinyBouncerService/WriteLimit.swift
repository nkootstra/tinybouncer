import ControlAPI
import Foundation

/// How often a caller below `editor` may write: at most `maximumWrites` write calls, dry runs
/// included, in any `window` seconds, counted per kind of caller as the host identified it.
///
/// A dry run counts because it probes the policy as a write would. Only calls the limit let
/// through count, whatever came of them, so a caller that keeps calling while refused is not
/// kept out longer. A caller is its role and its identity's verified kind, name and user id, never
/// what it claimed about itself and not its session: every connection of one kind of caller shares
/// one budget, so a command run in a loop, each run a new process and session, is counted together.
/// Callers whose host gave no user share one budget of their own.
///
/// Kept in memory only, with no timer: each call prunes what has aged out by the service's own
/// clock, so a restart of the service clears every count. Times later than `now`, left by a
/// clock set back, are dropped, so a clock change cannot keep a caller out.
struct WriteLimit {
  static let maximumWrites = 30
  static let window: TimeInterval = 60

  /// Who is counted: what the host says about the caller.
  private struct Key: Hashable {
    let role: CallerRole
    let kind: Open<CallerIdentity.Kind>
    let name: String
    let userID: Int?
  }

  private struct Count {
    /// When each write the limit let through was made, oldest first; at most `maximumWrites`.
    var writes: [Date] = []
    /// Until when a refusal is not recorded again: the end of the window the caller was refused in.
    var quietUntil: Date?
  }

  private var counts: [Key: Count] = [:]

  /// What the limit decided for one write call.
  enum Decision: Equatable {
    /// The call may go on, and is counted.
    case admit
    /// The call is refused: the caller may write again at `retryAt`, `retryAfter` whole seconds
    /// from now. `record` is true for the first refusal in a window, the one the audit log keeps.
    case refuse(retryAt: Date, retryAfter: Int, record: Bool)
  }

  /// Decides a write call from `caller` at `now`, counting it when it is let through. Callers at
  /// `editor` or above are never limited: a person importing rules must not be held up.
  mutating func decide(for caller: Caller, at now: Date) -> Decision {
    prune(at: now)
    guard caller.role < .editor else { return .admit }
    let key = Key(
      role: caller.role, kind: caller.identity.kind, name: caller.identity.name,
      userID: caller.identity.user?.id)
    var count = counts[key, default: Count()]
    guard count.writes.count >= Self.maximumWrites, let oldest = count.writes.first else {
      count.writes.append(now)
      counts[key] = count
      return .admit
    }
    // Both rounded up, so a caller that waits until either is let through.
    let retryAt = Date(
      timeIntervalSinceReferenceDate: (oldest + Self.window).timeIntervalSinceReferenceDate
        .rounded(.up))
    let retryAfter = max(1, Int(retryAt.timeIntervalSince(now).rounded(.up)))
    let record = count.quietUntil.map { now >= $0 } ?? true
    if record { count.quietUntil = now + Self.window }
    counts[key] = count
    return .refuse(retryAt: retryAt, retryAfter: retryAfter, record: record)
  }

  /// Forgets writes older than the window or later than `now`, and callers with nothing left to
  /// remember, so the table holds only callers active within the last window.
  private mutating func prune(at now: Date) {
    counts = counts.compactMapValues { count in
      var count = count
      count.writes.removeAll { $0 <= now - Self.window || $0 > now }
      if let quiet = count.quietUntil, quiet <= now || quiet > now + Self.window {
        count.quietUntil = nil
      }
      return count.writes.isEmpty && count.quietUntil == nil ? nil : count
    }
  }
}
