import ControlAPI
import Foundation

/// The alerts as the panel and the menu-bar item show them: the open ones oldest first, one at a
/// time, the rest queued behind it, and the missed ones counted.
public struct AlertQueue: Hashable, Sendable {
  /// The open alerts, oldest first; the panel shows the first and queues the rest.
  public let open: [AlertCard]
  /// The alerts nobody answered in time, whose connections went through.
  public let missed: [AlertCard]

  public init(_ alerts: [ConnectionAlert]) {
    let cards = alerts.sorted { ($0.openedAt, $0.id.uuidString) < ($1.openedAt, $1.id.uuidString) }
      .map(AlertCard.init)
    open = cards.filter { !$0.isMissed }
    missed = cards.filter(\.isMissed)
  }

  public static let empty = AlertQueue([])

  /// The alert the panel shows now.
  public var current: AlertCard? { open.first }

  /// How many wait behind the one shown.
  public var behind: Int { max(open.count - 1, 0) }

  /// The Dock icon's badge: how many alerts wait, or nil for none.
  public var badge: String? { open.isEmpty ? nil : String(open.count) }

  /// The Dock icon's badge for the alerts and the `proposals` waiting together, or nil for none.
  public func badge(withProposals proposals: Int) -> String? {
    let total = open.count + max(proposals, 0)
    return total == 0 ? nil : String(total)
  }

  /// What the panel's title says of the queue: "2 more waiting", or nil when it is the only one.
  public var queueWords: String? {
    switch behind {
    case 0: nil
    case 1: "1 more waiting"
    default: "\(behind) more waiting"
    }
  }

  /// What VoiceOver adds to the menu-bar item's label for open alerts.
  public var accessibilitySuffix: String {
    switch open.count {
    case 0: ""
    case 1: ", 1 connection alert waiting"
    default: ", \(open.count) connection alerts waiting"
    }
  }

  /// The menu-bar item's count, or nil when none waits.
  public var menuBarCount: String? { badge }
}

/// Which open alerts are new since the app last read them, to tell the person when the panel
/// cannot be seen. The first read is the starting point and announces nothing.
public struct AlertArrivals: Hashable, Sendable {
  private var seen: Set<UUID>?

  public init() {}

  public mutating func read(_ queue: AlertQueue?) -> [AlertCard] {
    guard let queue else { return [] }
    let ids = Set(queue.open.map(\.id))
    guard let seen else {
      self.seen = ids
      return []
    }
    self.seen = seen.union(ids)
    return queue.open.filter { !seen.contains($0.id) }
  }
}

/// A system notification about new alerts: the title is the app's own; the body names the program
/// and place after a label, escaped and cut short. It offers no action: a button would be one
/// click from the lock screen; answering happens in the panel.
public struct AlertNotice: Hashable, Sendable {
  /// The most alerts announced one by one; more arriving at once share one notice.
  public static let separateLimit = 3
  public static let nameLimit = 60

  public let alertID: UUID?
  public let title: String
  public let body: String

  public static func notices(for arrivals: [AlertCard]) -> [AlertNotice] {
    guard arrivals.count <= separateLimit else {
      return [
        AlertNotice(
          alertID: nil, title: "\(arrivals.count) programs want to connect",
          body: "Open Tiny Bouncer to allow or deny each.")
      ]
    }
    return arrivals.map { card in
      let program = card.programFields.first?.value ?? "unknown"
      let place = card.host.value
      return AlertNotice(
        alertID: card.id, title: "A program wants to connect",
        body: "Program: \(cut(program)). To: \(cut(place)):\(card.port.value).")
    }
  }

  private static func cut(_ text: String) -> String {
    let scalars = text.unicodeScalars
    let kept = String(String.UnicodeScalarView(scalars.prefix(nameLimit)))
    return scalars.count > nameLimit ? kept + "…" : kept
  }
}

/// When the alert panel's buttons may be used: not for `delay` after each alert is shown, so a
/// click or key meant for something else does not answer it. Restarted for every alert shown,
/// including the next one in the queue.
public struct AlertLockout: Hashable, Sendable {
  public static let delay: TimeInterval = 1

  private var shownAt: Date?
  private var shown: UUID?

  public init() {}

  /// `alert` is on screen at `now`; the lockout restarts when it is not the one shown before.
  public mutating func show(_ alert: UUID?, at now: Date) {
    guard alert != shown else { return }
    shown = alert
    shownAt = alert == nil ? nil : now
  }

  public func isOpen(at now: Date) -> Bool {
    guard let shownAt else { return false }
    return now.timeIntervalSince(shownAt) >= Self.delay
  }
}

/// Keys the panel reacts to, and what each does. Return never allows anything.
public enum PanelKey: Hashable, Sendable, CaseIterable {
  case escape
  case `return`
  case space
  case other

  /// What a key does while the panel shows an alert.
  public enum Action: Hashable, Sendable {
    /// Deny this once, the safest answer.
    case denyOnce
    case nothing
  }

  public var action: Action {
    switch self {
    case .escape: .denyOnce
    case .return, .space, .other: .nothing
    }
  }
}

/// How the app's watch for alerts goes on after each wait for a change, so a missing extension is
/// not asked in a storm.
public struct AlertWatchSchedule: Hashable, Sendable {
  public static let retry = Duration.seconds(2)
  public static let longest = Duration.seconds(30)

  private var failures = 0

  public init() {}

  /// The pause before the next wait: none after a wait that was answered; longer after each one
  /// that failed, up to `longest`.
  public mutating func next(afterWaitFailed failed: Bool) -> Duration {
    guard failed else {
      failures = 0
      return .zero
    }
    failures += 1
    return min(Self.retry * (1 << min(failures - 1, 4)), Self.longest)
  }
}
