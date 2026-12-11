import Foundation
import TinyBouncerCore

/// How many alerts the board opens, and how long it remembers one nobody answered.
public enum AlertLimits {
  /// The most single alerts open for one program; the next place it reaches goes to its summary.
  public static let openPerProgram = 3
  /// The most alerts open at once, summaries included; a flow beyond it is not asked about.
  public static let open = 20
  /// The most new single alerts opened within `promptWindow`; the next goes to a summary.
  public static let promptsPerWindow = 3
  public static let promptWindow: TimeInterval = 10
  /// How long a missed alert's places are remembered, in memory only, so a retry is not held again.
  public static let missedMemory: TimeInterval = 600
  /// The most missed alerts kept for the person to answer later; the oldest go first.
  public static let missedKept = 50
}

/// The program an alert is about: its code ID, or the executable path of unsigned code, or
/// neither.
public enum AlertProgram: Hashable, Sendable {
  case code(CodeID)
  case path(String)
  case unidentified

  init(_ process: ProcessIdentity) {
    if let codeID = process.codeID {
      self = .code(codeID)
    } else if let path = process.path {
      self = .path(path)
    } else {
      self = .unidentified
    }
  }
}

/// The far end an alert is about: a name when the flow was opened by one, else the address.
public enum AlertPlace: Hashable, Sendable {
  case host(String)
  case address(InternetAddress)
  case unknown
}

/// What flows share when they join one alert: program, place, port and protocol.
public struct AlertKey: Hashable, Sendable {
  public let program: AlertProgram
  public let place: AlertPlace
  public let port: UInt16?
  public let `protocol`: NetworkProtocol

  public init(_ connection: ConnectionAttempt) {
    program = AlertProgram(connection.process)
    if let name = connection.remoteHostname, !name.isEmpty {
      place = .host(DNSName(name).text)
    } else if let address = connection.remoteAddress {
      place = .address(address)
    } else {
      place = .unknown
    }
    port = connection.port
    self.protocol = connection.protocol
  }
}

/// One alert on the board: a question for the person with the flows waiting for the answer.
public struct BoardAlert<Flow: Hashable & Sendable>: Sendable {
  public enum Kind: Hashable, Sendable {
    /// One program, place, port and protocol.
    case single
    /// A program that reached more places than it may ask about one by one; `connection` is the
    /// first of them, and `places` counts every one that joined.
    case summary
  }

  public enum Status: Hashable, Sendable {
    /// Waiting for the person.
    case open
    /// Nobody answered in time; the flows got the no-answer verdict. Still listed.
    case missed(since: Date)
  }

  public let id: UUID
  public let kind: Kind
  public fileprivate(set) var status: Status
  /// The connection that opened the alert. A single alert's answer is built from it.
  public let connection: ConnectionAttempt
  public let openedAt: Date
  /// The places that joined: one for a single alert.
  public var places: Int { keys.count }
  /// The flows held for the answer.
  public fileprivate(set) var waiting: Set<Flow>
  /// Flows that joined but were not held, because no room was left to hold them.
  public fileprivate(set) var alsoWaiting: Int
  /// Flows that came after the alert was missed and were let through unasked.
  public fileprivate(set) var missedFlows: Int

  fileprivate let program: AlertProgram
  fileprivate var keys: Set<AlertKey>
}

/// What happened to a flow that reached the board.
public enum AlertArrival: Hashable, Sendable {
  /// A new alert is open; show it and hold the flow.
  case opened(UUID, summary: Bool)
  /// An alert is open for this flow already; hold the flow with it.
  case joined(UUID)
  /// The place was asked about and nobody answered lately: do not hold the flow; it gets the
  /// no-answer verdict.
  case remembered
  /// `AlertLimits.open` alerts are open: do not hold or ask; the flow gets the no-answer verdict.
  case full

  /// Whether the flow is held for an answer.
  public var holds: Bool {
    switch self {
    case .opened, .joined: true
    case .remembered, .full: false
    }
  }
}

/// The open alerts of the development filter and the rules for opening and joining them, with no
/// clock and no locks: callers pass the time and the new id, and the extension keeps the value
/// behind one lock.
///
/// A flow joins the alert whose key (program, place, port, protocol) it has. A program gets
/// `AlertLimits.openPerProgram` single alerts, and at most `AlertLimits.promptsPerWindow` new ones
/// open within `AlertLimits.promptWindow`; the place after that joins the program's one summary
/// alert instead. At most `AlertLimits.open` are open overall. An alert whose last held flow left
/// without an answer is missed: it stays listed, its places are remembered for
/// `AlertLimits.missedMemory`, and flows to them are not held again.
public struct AlertBoard<Flow: Hashable & Sendable>: Sendable {
  private var entries: [UUID: BoardAlert<Flow>] = [:]
  private var openings: [Date] = []
  /// Changes by one whenever what `alerts` lists changes, for a reader that waits for a change.
  public private(set) var revision = 0
  /// Flows that were let through unasked because the board was full.
  public private(set) var unprompted = 0
  public private(set) var isStopped = false

  public init() {}

  /// Every alert, oldest first.
  public var alerts: [BoardAlert<Flow>] {
    entries.values.sorted { ($0.openedAt, $0.id.uuidString) < ($1.openedAt, $1.id.uuidString) }
  }

  public var openCount: Int { entries.values.count(where: { $0.status == .open }) }

  /// Takes `flow` in as `connection`. `id` names the alert if one is opened.
  public mutating func arrive(
    _ flow: Flow, as connection: ConnectionAttempt, at now: Date, newID id: UUID
  ) -> AlertArrival {
    guard !isStopped else { return .full }
    let key = AlertKey(connection)
    let program = key.program
    if let joined = entries.values.first(where: { $0.status == .open && $0.keys.contains(key) }) {
      return join(flow, to: joined.id)
    }
    if let missed = entries.values.first(where: { $0.isRemembering(key, at: now) }) {
      update(missed.id) { $0.missedFlows += 1 }
      return .remembered
    }
    if let summary = entries.values.first(where: {
      $0.kind == .summary && $0.status == .open && $0.program == program
    }) {
      update(summary.id) { $0.keys.insert(key) }
      return join(flow, to: summary.id)
    }
    guard openCount < AlertLimits.open else {
      unprompted += 1
      return .full
    }
    openings.removeAll { now.timeIntervalSince($0) >= AlertLimits.promptWindow }
    let singles = entries.values.count(where: {
      $0.kind == .single && $0.status == .open && $0.program == program
    })
    let summary =
      singles >= AlertLimits.openPerProgram || openings.count >= AlertLimits.promptsPerWindow
    if !summary { openings.append(now) }
    // A new alert for a place supersedes the missed one the memory of which has lapsed.
    for old in entries.values where old.status != .open && old.keys.contains(key) {
      entries[old.id] = nil
    }
    entries[id] = BoardAlert(
      id: id, kind: summary ? .summary : .single, status: .open, connection: connection,
      openedAt: now, waiting: [flow], alsoWaiting: 0, missedFlows: 0,
      program: program, keys: [key])
    revision += 1
    return .opened(id, summary: summary)
  }

  /// The flow could not be held after `arrive` took it in: it is let through, and the alert says
  /// so as "also waiting".
  public mutating func flowNotHeld(_ flow: Flow, by id: UUID) {
    update(id) {
      if $0.waiting.remove(flow) != nil { $0.alsoWaiting += 1 }
    }
    markMissedIfEmpty(id, at: nil)
  }

  /// `flow` stopped waiting without an answer, as when its hold ran out. An alert with no flow
  /// left is missed from `now`.
  public mutating func flowLeft(_ flow: Flow, at now: Date) {
    guard let id = entries.values.first(where: { $0.waiting.contains(flow) })?.id else { return }
    update(id) { $0.waiting.remove(flow) }
    markMissedIfEmpty(id, at: now)
  }

  /// Answers alert `id`: the flows it held, which the caller resumes with the person's verdict,
  /// and the alert is gone. Nil when no such alert is on the board, as when another path took it.
  public mutating func answer(_ id: UUID) -> [Flow]? {
    guard let alert = entries.removeValue(forKey: id) else { return nil }
    revision += 1
    return Array(alert.waiting)
  }

  /// Drops every alert and hands back the flows they held; nothing is held from now on.
  public mutating func stop() -> [Flow] {
    isStopped = true
    defer {
      entries = [:]
      revision += 1
    }
    return entries.values.flatMap(\.waiting)
  }

  private mutating func join(_ flow: Flow, to id: UUID) -> AlertArrival {
    update(id) { $0.waiting.insert(flow) }
    return .joined(id)
  }

  private mutating func markMissedIfEmpty(_ id: UUID, at now: Date?) {
    guard let alert = entries[id], alert.status == .open, alert.waiting.isEmpty else { return }
    update(id) { $0.status = .missed(since: now ?? $0.openedAt) }
    let missed = entries.values.filter { $0.status != .open }
      .sorted { ($0.openedAt, $0.id.uuidString) < ($1.openedAt, $1.id.uuidString) }
    for old in missed.dropLast(AlertLimits.missedKept) { entries[old.id] = nil }
  }

  private mutating func update(_ id: UUID, _ change: (inout BoardAlert<Flow>) -> Void) {
    guard var alert = entries[id] else { return }
    change(&alert)
    entries[id] = alert
    revision += 1
  }
}

extension BoardAlert {
  fileprivate func isRemembering(_ key: AlertKey, at now: Date) -> Bool {
    guard case .missed(let since) = status, keys.contains(key) else { return false }
    return now.timeIntervalSince(since) < AlertLimits.missedMemory
  }
}
