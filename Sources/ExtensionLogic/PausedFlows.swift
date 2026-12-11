/// How long and how many flows the filter holds while their code's identity is looked up.
public enum FlowPause {
  /// The longest a flow is held. A lookup takes 1 to 80 ms and they run one at a time, so this
  /// covers a few slow ones in a row; past it the flow is decided as an unidentified program. The
  /// system drops a UDP flow held for 10 seconds, far beyond it, and holds TCP indefinitely.
  public static let timeout: Duration = .milliseconds(250)
  /// The most flows held at once; a flow beyond it is not held.
  public static let capacity = 256
}

/// The flows the filter holds until it knows who opened them, so each is resumed exactly once:
/// by the lookup, by the timeout or when the filter stops, whichever takes it first.
///
/// A value with no locks; the extension keeps it behind one. Resuming a flow that is not held is
/// invalid, so every path takes the flow out with `take` or `stop` before resuming it, and only
/// the one that got it resumes it.
public struct PausedFlows<Key: Hashable & Sendable, Flow> {
  public let capacity: Int
  private var held: [Key: Flow] = [:]
  /// Set by `stop`; nothing is held after it.
  public private(set) var isStopped = false

  /// `capacity` below one holds none.
  public init(capacity: Int = FlowPause.capacity) {
    self.capacity = max(capacity, 0)
  }

  public var count: Int { held.count }

  /// Holds `flow` under `key`. False when the filter stopped, `capacity` flows are held or `key`
  /// is held already: the flow is not held, and the caller decides it without waiting.
  public mutating func hold(_ flow: Flow, as key: Key) -> Bool {
    guard !isStopped, held.count < capacity, held[key] == nil else { return false }
    held[key] = flow
    return true
  }

  /// The flow held under `key`, no longer held; nil when none is, as when another path took it.
  public mutating func take(_ key: Key) -> Flow? {
    held.removeValue(forKey: key)
  }

  /// Every flow held, no longer held, and holds none from now on.
  public mutating func stop() -> [Flow] {
    isStopped = true
    defer { held = [:] }
    return Array(held.values)
  }
}

extension PausedFlows: Sendable where Flow: Sendable {}
