import ControlAPI
import Synchronization
import TinyBouncerClient

/// The app's one client of the Control API for its whole life, so the extension sees one session
/// and its audit log groups everything the app did; and the connection state each call leaves.
///
/// The app is a thin client: every call goes through `call(_:)` unchanged, and nothing here
/// decides policy. The role the app is answered as is the extension's decision from the app's
/// signature; nothing the app sends asks for one.
public final class ControlSession: Sendable {
  private let client: ControlClient?
  private let reach: Reach
  private let state = Mutex(ConnectionState.checking)

  /// What the transport last said about a request that got no answer.
  private final class Reach: Sendable {
    let last = Mutex<SystemReachFailure?>(nil)
  }

  /// A session over the client `make` gives, which it hands what to tell when a request gets no
  /// answer; nil when this copy of the app cannot connect, as `ControlClient.app(reachFailed:)`.
  public init(
    _ make: (_ reachFailed: @escaping @Sendable (SystemReachFailure) -> Void) -> ControlClient?
  ) {
    let reach = Reach()
    self.reach = reach
    client = make { failure in reach.last.withLock { $0 = failure } }
    if client == nil { state.withLock { $0 = .notThisBuild } }
  }

  /// The connection state the last call left.
  public var connection: ConnectionState { state.withLock { $0 } }

  /// Sends `body`'s calls on the session's client and records the connection state they leave.
  /// Without a client nothing is sent and the call fails with `unavailable`. `body` throws only
  /// what `ControlClient` throws; anything else would be read as an answer it cannot read.
  public func call<T: Sendable>(
    _ body: @Sendable (ControlClient) async throws -> T
  ) async -> Result<T, ControlError> {
    guard let client else { return .failure(.unavailable) }
    reach.last.withLock { $0 = nil }
    do {
      let value = try await body(client)
      state.withLock { $0 = .connected }
      return .success(value)
    } catch {
      let error = error as? ControlError ?? .undecodableAnswer
      let reached = reach.last.withLock { $0 }
      state.withLock { $0 = ConnectionState(after: error, reach: reached) }
      return .failure(error)
    }
  }
}
