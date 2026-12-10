import Synchronization

/// A value made once, later, that callers can wait for without blocking a thread: the system
/// extension's policy service, which is made on a background queue at start while XPC requests may
/// already arrive. Every `value()` before `set(_:)` suspends until it; every one after returns at
/// once. Setting it again changes nothing.
public final class Eventually<Value: Sendable>: Sendable {
  private enum State {
    case waiting([CheckedContinuation<Value, Never>])
    case ready(Value)
  }

  private let state = Mutex(State.waiting([]))

  public init() {}

  /// Makes `value` the value, once, and resumes everyone waiting for it.
  public func set(_ value: Value) {
    let waiting: [CheckedContinuation<Value, Never>] = state.withLock { state in
      guard case .waiting(let waiting) = state else { return [] }
      state = .ready(value)
      return waiting
    }
    for continuation in waiting { continuation.resume(returning: value) }
  }

  /// The value, once it is set.
  public func value() async -> Value {
    await withCheckedContinuation { continuation in
      let ready: Value? = state.withLock { state in
        switch state {
        case .ready(let value): return value
        case .waiting(var waiting):
          waiting.append(continuation)
          state = .waiting(waiting)
          return nil
        }
      }
      if let ready { continuation.resume(returning: ready) }
    }
  }
}
