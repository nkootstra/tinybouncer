import Foundation

/// Totals since the extension started, kept for every flow, including those `RecentFlows` no
/// longer holds.
public struct FlowCounters: Hashable, Sendable, Codable {
  /// Most distinct failure keys counted apart; later ones are counted under `otherFailures`.
  public static let maximumFailureKeys = 32
  public static let otherFailures = "other"

  /// When counting began, the extension's start; nil from an extension that does not say.
  public var countingSince: Date?

  public var flowsSeen = 0
  public var flowsDropped = 0
  public var hostnameMissing = 0
  /// Lookups the identity cache answered.
  public var cacheHits = 0
  /// Lookups that asked the system, and the time they took in microseconds.
  public var lookups = 0
  public var lookupMicrosecondsTotal: Int64 = 0
  public var lookupMicrosecondsMax: Int64 = 0
  /// Lookups dropped because too many were pending.
  public var lookupsSkipped = 0
  /// Flows a deny rule matched while shadowing, which enforcing would have dropped.
  public var policyWouldDrop = 0
  /// Flows a deny rule dropped while enforcing; also counted in `flowsDropped`.
  public var policyDropped = 0
  /// Flows held while their code's identity was looked up.
  public var flowsHeld = 0
  /// Held flows allowed because the lookup did not answer within `FlowPause.timeout`.
  public var resumedByTimeout = 0
  /// Flows allowed without their identity because too many waited for it: held ones whose lookup
  /// was dropped from the full queue, and ones not held because `FlowPause.capacity` were.
  public var overflowed = 0
  /// Held flows allowed with no answer because the filter stopped.
  public var resumedOnStop = 0
  /// Finished lookups that gave no identity, by `FlowIdentity` failure: an issue label such as
  /// `lookupFailed(100001)`, `gone` or `noToken`.
  public var failures: [String: Int] = [:]

  public init() {}

  mutating func countFailure(_ key: String) {
    if failures[key] == nil, failures.count >= Self.maximumFailureKeys {
      failures[Self.otherFailures, default: 0].countOne()
    } else {
      failures[key, default: 0].countOne()
    }
  }
}

/// The most recent flows, oldest evicted first, and the counters over every flow since the
/// extension started.
///
/// A value with no locks; the extension holds it behind one. Memory is bounded: at most
/// `capacity` records and `FlowCounters.maximumFailureKeys` + 1 failure keys.
///
/// A flow is added as it is decided, usually with a `.pending` identity, and its lookup completed
/// later by the sequence number `add` returned. A lookup that completes after its record was
/// evicted still counts.
public struct RecentFlows: Sendable {
  public static let defaultCapacity = 200

  public let capacity: Int
  public private(set) var counters = FlowCounters()
  private var slots: [FlowRecord] = []
  /// The sequence number the next record gets; record `n` is at `slots[n % capacity]`.
  private var nextSequence: UInt64 = 0

  /// `capacity` below one keeps one record. `since` is when counting began, for the app to say
  /// over what period the counters run; `counters` are the totals to carry on from.
  public init(
    capacity: Int = defaultCapacity, since: Date? = nil, counters: FlowCounters = FlowCounters()
  ) {
    self.capacity = max(capacity, 1)
    self.counters = counters
    self.counters.countingSince = since ?? counters.countingSince
    slots.reserveCapacity(self.capacity)
  }

  /// Adds a decided flow, evicting the oldest record when full, and counts it. Returns the number
  /// to complete its lookup with.
  @discardableResult
  public mutating func add(_ record: FlowRecord) -> UInt64 {
    let sequence = nextSequence
    nextSequence &+= 1
    if slots.count < capacity {
      slots.append(record)
    } else {
      slots[Int(sequence % UInt64(capacity))] = record
    }
    counters.flowsSeen.countOne()
    if record.verdict == .drop { counters.flowsDropped.countOne() }
    if !record.hasHostname { counters.hostnameMissing.countOne() }
    count(record.identity, lookupMicroseconds: record.lookupMicroseconds)
    if let policy = record.policy { count(policy) }
    return sequence
  }

  /// The rules decided record `sequence`, added without `policy`. `verdict` is what the filter
  /// gave the flow when it was held until now, and nil when the verdict it was added with stands.
  /// Call it at most once per record, and only for one added without a policy.
  public mutating func settle(
    _ sequence: UInt64, policy: PolicyOutcome, verdict: FlowVerdict? = nil
  ) {
    if verdict == .drop { counters.flowsDropped.countOne() }
    count(policy)
    guard let index = index(of: sequence) else { return }
    if let verdict { slots[index].verdict = verdict }
    slots[index].policy = policy
  }

  /// A flow was held for its code's identity.
  public mutating func countHeld() {
    counters.flowsHeld.countOne()
  }

  /// A held flow was let go without the lookup's answer.
  public mutating func countResumedWithoutAnswer(_ cause: UnansweredCause) {
    switch cause {
    case .timeout: counters.resumedByTimeout.countOne()
    case .overflow: counters.overflowed.countOne()
    case .stop: counters.resumedOnStop.countOne()
    }
  }

  /// A flow that would have been held was allowed at once: `FlowPause.capacity` flows were held.
  public mutating func countNotHeld() {
    counters.overflowed.countOne()
  }

  private mutating func count(_ policy: PolicyOutcome) {
    if policy.drops {
      counters.policyDropped.countOne()
    } else if policy.reason == .denyRule {
      counters.policyWouldDrop.countOne()
    }
  }

  /// Where record `sequence` is, while it is still held.
  private func index(of sequence: UInt64) -> Int? {
    guard sequence < nextSequence, nextSequence - sequence <= UInt64(slots.count) else {
      return nil
    }
    return Int(sequence % UInt64(capacity))
  }

  /// The lookup for record `sequence` finished with `identity`; `lookupMicroseconds` is nil when
  /// the cache answered; `executablePath` is the program's path when the lookup found it, kept
  /// unless the record has one. Call it once per pending record.
  public mutating func complete(
    _ sequence: UInt64, identity: FlowIdentity, lookupMicroseconds: Int64?,
    executablePath: String? = nil
  ) {
    count(identity, lookupMicroseconds: lookupMicroseconds)
    guard let index = index(of: sequence), slots[index].identity == .pending else { return }
    slots[index].identity = identity
    slots[index].lookupMicroseconds = lookupMicroseconds
    if slots[index].executablePath == nil {
      slots[index].executablePath = FlowRecord.cut(executablePath, to: FlowRecord.pathLimit)
    }
  }

  /// The records held, newest first.
  public var records: [FlowRecord] {
    let count = UInt64(slots.count)
    guard count > 0 else { return [] }
    return (1...count).map { back in slots[Int((nextSequence - back) % UInt64(capacity))] }
  }

  /// The records and counters, to send to the app.
  public var snapshot: FlowSnapshot {
    FlowSnapshot(records: records, counters: counters)
  }

  private mutating func count(_ identity: FlowIdentity, lookupMicroseconds: Int64?) {
    switch identity {
    case .pending: return
    case .skipped:
      counters.lookupsSkipped.countOne()
      return
    default: break
    }
    if let failure = identity.failureKey { counters.countFailure(failure) }
    if identity == .noToken { return }
    if let microseconds = lookupMicroseconds {
      counters.lookups.countOne()
      counters.lookupMicrosecondsTotal =
        counters.lookupMicrosecondsTotal.addingReportingOverflow(max(microseconds, 0))
          .overflow ? .max : counters.lookupMicrosecondsTotal + max(microseconds, 0)
      counters.lookupMicrosecondsMax = max(counters.lookupMicrosecondsMax, microseconds)
    } else {
      counters.cacheHits.countOne()
    }
  }
}

/// A first-in, first-out queue of at most `capacity` elements that drops its oldest element to
/// make room, so a burst cannot grow memory.
public struct DropOldestQueue<Element> {
  public let capacity: Int
  private var elements: [Element] = []

  /// `capacity` below one keeps one element.
  public init(capacity: Int) {
    self.capacity = max(capacity, 1)
    elements.reserveCapacity(self.capacity)
  }

  public var count: Int { elements.count }
  public var isEmpty: Bool { elements.isEmpty }

  /// Appends `element`; returns the oldest element when it had to be dropped to make room.
  public mutating func push(_ element: Element) -> Element? {
    let dropped = elements.count >= capacity ? elements.removeFirst() : nil
    elements.append(element)
    return dropped
  }

  /// Removes and returns the oldest element.
  public mutating func pop() -> Element? {
    elements.isEmpty ? nil : elements.removeFirst()
  }
}

extension DropOldestQueue: Sendable where Element: Sendable {}

/// Why a held flow was allowed without its lookup's answer.
public enum UnansweredCause: Sendable {
  /// The lookup did not answer within `FlowPause.timeout`.
  case timeout
  /// The lookup was dropped from the full queue.
  case overflow
  /// The filter stopped.
  case stop
}

extension Int {
  /// Adds one, staying at `Int.max` rather than trapping: a counter must never stop the filter.
  fileprivate mutating func countOne() {
    if self < .max { self += 1 }
  }
}
