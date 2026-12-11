import ControlAPI
import Foundation
import TinyBouncerCore

/// The flows held for a person's answer and the alerts they wait on, with no clock and no locks:
/// an `AlertBoard` for the questions and a second `PausedFlows` pool, of `AlertPolicy.capacity`,
/// for the flows, so these long holds cannot starve the short ones held for a lookup. A flow
/// leaves by exactly one way, whichever takes it first: the answer (`answered`), its own timeout
/// (`leave`) or the stop; the caller resumes what each hands back, once.
public struct AlertHold<Held: Sendable>: Sendable {
  /// Why a flow was not held.
  public enum NotHeld: Hashable, Sendable {
    /// The place was asked about lately and nobody answered.
    case remembered
    /// `AlertLimits.open` alerts are open.
    case boardFull
    /// `AlertPolicy.capacity` flows are held already.
    case poolFull
    /// The filter is stopping.
    case stopped
  }

  public enum Hold: Hashable, Sendable {
    /// Held for `alert`, which this flow opened when `opened`.
    case held(alert: UUID, opened: Bool)
    case notHeld(NotHeld)
  }

  private var board = AlertBoard<UUID>()
  private var pool = PausedFlows<UUID, Held>(capacity: AlertPolicy.capacity)

  public init() {}

  public var alerts: [BoardAlert<UUID>] { board.alerts }
  public var count: Int { pool.count }
  public var isStopped: Bool { pool.isStopped }

  /// Holds `held` as flow `flow`, which opened `connection`, on an alert: a new one with id
  /// `newID`, or one open for the same place already. A flow that cannot be held is told so, the
  /// alert counting it as also waiting, and the caller decides it unasked.
  public mutating func hold(
    _ held: Held, as flow: UUID, connection: ConnectionAttempt, at now: Date, newID: UUID
  ) -> Hold {
    if pool.isStopped { return .notHeld(.stopped) }
    let arrival = board.arrive(flow, as: connection, at: now, newID: newID)
    let alert: UUID
    let opened: Bool
    switch arrival {
    case .opened(let id, _): (alert, opened) = (id, true)
    case .joined(let id): (alert, opened) = (id, false)
    case .remembered: return .notHeld(.remembered)
    case .full: return .notHeld(.boardFull)
    }
    guard pool.hold(held, as: flow) else {
      board.flowNotHeld(flow, by: alert)
      return .notHeld(.poolFull)
    }
    return .held(alert: alert, opened: opened)
  }

  /// The flows alert `id` held, no longer held, and the alert gone; empty when the board has no
  /// such alert, or it was missed and holds none.
  public mutating func answered(_ id: UUID) -> [Held] {
    (board.answer(id) ?? []).compactMap { pool.take($0) }
  }

  /// Takes `flow` out, as when its wait ran out; the alert it waited on is missed from `now` when
  /// it was the last. Nil when another way took it first.
  public mutating func leave(_ flow: UUID, at now: Date) -> Held? {
    guard let held = pool.take(flow) else { return nil }
    board.flowLeft(flow, at: now)
    return held
  }

  /// Every flow held, no longer held, with every alert dropped; nothing is held from now on.
  public mutating func stop() -> [Held] {
    _ = board.stop()
    return pool.stop()
  }
}

/// What the extension has told the service about the alerts, so it can say, from the board as it
/// is now, which to register or change and which to withdraw. Reconciling from the current state
/// rather than replaying each change keeps a late step from bringing back an alert that was
/// answered.
public struct AlertRegistry: Sendable {
  public struct Plan: Hashable, Sendable {
    public var register: [ConnectionAlert] = []
    public var withdraw: [UUID] = []
    public var isEmpty: Bool { register.isEmpty && withdraw.isEmpty }
  }

  private var told: [UUID: ConnectionAlert] = [:]

  public init() {}

  /// What to tell the service so it matches `alerts`, remembered as told.
  public mutating func plan<Flow>(for alerts: [BoardAlert<Flow>]) -> Plan {
    var plan = Plan()
    var current: [UUID: ConnectionAlert] = [:]
    for alert in alerts {
      let mapped = ConnectionAlert(alert)
      current[alert.id] = mapped
      if told[alert.id] != mapped { plan.register.append(mapped) }
    }
    plan.withdraw = told.keys.filter { current[$0] == nil }.sorted { $0.uuidString < $1.uuidString }
    told = current
    return plan
  }
}

extension ConnectionAlert {
  /// The alert as the service lists it: the board's facts, with what is wrong with the program's
  /// identity in short words.
  public init<Flow>(_ alert: BoardAlert<Flow>) {
    let connection = alert.connection
    var issues: [String] = []
    if connection.process.codeID == nil, connection.process.path != nil {
      issues.append("unsigned")
    }
    self.init(
      id: alert.id, kind: alert.kind == .single ? .single : .summary,
      status: alert.status == .open ? .open : .missed, openedAt: alert.openedAt,
      codeID: connection.process.codeID, path: connection.process.path,
      hostname: connection.remoteHostname, address: connection.remoteAddress,
      port: connection.port, protocol: connection.protocol, direction: connection.direction,
      owner: connection.owner, places: alert.places,
      waiting: alert.waiting.count + alert.alsoWaiting, missedFlows: alert.missedFlows,
      issues: issues)
  }
}
