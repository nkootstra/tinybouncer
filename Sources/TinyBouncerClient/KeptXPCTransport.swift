#if os(macOS)
  import ControlAPI
  import Foundation
  import Synchronization

  /// Sends every request over one XPC connection to a `ControlXPCService`, kept for the life of
  /// the transport, so the extension sees one session for the whole process: the write limit and
  /// the audit log count a client's calls together. A connection that ends is dropped and the next
  /// request makes a new one. A request with no answer within `timeout`, or any failure to get
  /// one, is `unavailable`, and drops the connection too.
  ///
  /// `connect` makes the connection, resumed or not: to the extension through its door
  /// (`XPCTransport`), or in tests to an anonymous listener in the same process.
  package final class KeptXPCTransport: ControlTransport, Sendable {
    /// Why a request got no answer, for the log.
    package enum Failure: Error, Hashable, Sendable {
      case noConnection(String)
      /// The door answered, with no endpoint for this code as the access it asked for.
      case refused
      case connection(Int)
      case ended
      case emptyAnswer
      case timedOut

      package var text: String {
        switch self {
        case .noConnection(let reason): "no connection: \(reason)"
        case .refused: "refused: the door has no endpoint for this code as the access it asked"
        case .connection(let code): "the connection failed, code \(code)"
        case .ended: "the connection ended; the extension may not run or a requirement failed"
        case .emptyAnswer: "the answer was empty"
        case .timedOut: "no answer in time"
        }
      }
    }

    /// Makes a connection whose remote object is a `ControlXPCService`, not yet resumed, or fails
    /// with why it could not.
    package typealias Connect =
      @Sendable (_ done: @escaping @Sendable (Result<NSXPCConnection, Failure>) -> Void) -> Void

    private let connect: Connect
    private let timeout: Duration
    private let failed: @Sendable (Failure) -> Void
    private typealias Waiter = @Sendable (Result<Kept, Failure>) -> Void

    /// The kept connection, a number for it so a late end of an old one drops nothing newer, and
    /// the requests waiting while a connection is being made, nil when none is.
    private let kept = Mutex<(connection: Kept?, generation: Int, waiting: [Waiter]?)>(
      (nil, 0, nil))

    /// Unchecked: NSXPCConnection may be used from any thread.
    private struct Kept: @unchecked Sendable {
      let connection: NSXPCConnection
      let generation: Int
    }

    /// - Parameter failed: Told why each request that got no answer failed, for the log.
    package init(
      timeout: Duration = .seconds(10), failed: @escaping @Sendable (Failure) -> Void = { _ in },
      connect: @escaping Connect
    ) {
      self.timeout = timeout
      self.failed = failed
      self.connect = connect
    }

    deinit {
      kept.withLock { $0.connection?.connection.invalidate() }
    }

    package func send(_ request: Data) async throws(ControlError) -> Data {
      let result: Result<Data, Failure> = await withCheckedContinuation { continuation in
        let once = Once(continuation)
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout.timeInterval) {
          once.finish(.failure(.timedOut))
        }
        connection { connected in
          switch connected {
          case .failure(let failure): once.finish(.failure(failure))
          case .success(let kept):
            let proxy = kept.connection.remoteObjectProxyWithErrorHandler { error in
              once.finish(.failure(.connection((error as NSError).code)))
            }
            guard let service = proxy as? ControlXPCService else {
              return once.finish(.failure(.connection(0)))
            }
            once.onEnd(of: kept.generation, in: self)
            service.handle(request) { answer in
              once.finish(answer.isEmpty ? .failure(.emptyAnswer) : .success(answer))
            }
          }
        }
      }
      switch result {
      case .success(let answer): return answer
      case .failure(let failure):
        failed(failure)
        throw .unavailable
      }
    }

    /// The kept connection, made and resumed first when there is none. One connect at a time:
    /// requests that come while one is under way wait for it and share what it makes.
    private func connection(_ done: @escaping @Sendable (Result<Kept, Failure>) -> Void) {
      enum Next {
        case use(Kept)
        case wait
        case connect
      }
      let next = kept.withLock { state -> Next in
        if let current = state.connection { return .use(current) }
        if state.waiting != nil {
          state.waiting?.append(done)
          return .wait
        }
        state.waiting = [done]
        return .connect
      }
      switch next {
      case .use(let current): return done(.success(current))
      case .wait: return
      case .connect: break
      }
      connect { [weak self] made in
        guard let self else { return done(.failure(.ended)) }
        let result: Result<Kept, Failure> =
          switch made {
          case .failure(let failure): .failure(failure)
          case .success(let connection): .success(Kept(connection: connection, generation: 0))
          }
        let (waiting, kept) = self.kept.withLock { state -> ([Waiter], Kept?) in
          let waiting = state.waiting ?? []
          state.waiting = nil
          guard case .success(let made) = result else { return (waiting, nil) }
          state.generation += 1
          let new = Kept(connection: made.connection, generation: state.generation)
          state.connection = new
          return (waiting, new)
        }
        if let kept {
          let generation = kept.generation
          kept.connection.invalidationHandler = { [weak self] in self?.drop(generation) }
          kept.connection.interruptionHandler = { [weak self] in self?.drop(generation) }
          kept.connection.resume()
        }
        let delivered: Result<Kept, Failure> = kept.map { .success($0) } ?? result
        for waiter in waiting { waiter(delivered) }
      }
    }

    /// Closes the kept connection when it is still `generation`; the next request connects anew.
    fileprivate func drop(_ generation: Int) {
      let dropped = kept.withLock { state -> Kept? in
        guard let current = state.connection, current.generation == generation else { return nil }
        state.connection = nil
        return current
      }
      dropped?.connection.invalidate()
    }

    /// Resumes the continuation with the first result only. A failure drops the connection the
    /// request went out on, so a stuck or broken one is not used again.
    private final class Once: Sendable {
      private let state: Mutex<CheckedContinuation<Result<Data, Failure>, Never>?>
      private let generation = Mutex<(Int, KeptXPCTransport)?>(nil)

      init(_ continuation: CheckedContinuation<Result<Data, Failure>, Never>) {
        state = Mutex(continuation)
      }

      func onEnd(of generation: Int, in transport: KeptXPCTransport) {
        self.generation.withLock { $0 = (generation, transport) }
      }

      func finish(_ result: Result<Data, Failure>) {
        guard let continuation = state.withLock({ $0.take() }) else { return }
        if case .failure = result, let (generation, transport) = generation.withLock({ $0 }) {
          transport.drop(generation)
        }
        continuation.resume(returning: result)
      }
    }
  }

  extension Duration {
    fileprivate var timeInterval: TimeInterval {
      let (seconds, attoseconds) = components
      return TimeInterval(seconds) + TimeInterval(attoseconds) / 1e18
    }
  }
#endif
