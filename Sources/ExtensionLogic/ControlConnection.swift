import ControlAPI
import Foundation
import Synchronization
import TinyBouncerService

/// One client connection to the Control API in the system extension: hands each request to the
/// one `PolicyService` as the caller the host decided for the connection, and says what it served
/// for the log.
///
/// The XPC handler calls `handle(_:reply:)` and returns at once; the answer comes on a task, so
/// no XPC queue waits on the service. A request over `PolicyService.maximumRequestSize` is refused
/// before it is copied anywhere, and a connection with `maximumInFlight` requests unanswered gets
/// `rateLimited` for the next, so one peer cannot queue unbounded work in front of the others.
/// `reply` is called exactly once for every request.
public final class ControlConnection: Sendable {
  /// The most requests one connection may have waiting for an answer. A client sends one at a
  /// time; an MCP server may send a few at once.
  public static let maximumInFlight = 8

  public let caller: Caller
  private let service: @Sendable () async -> PolicyService
  private let now: @Sendable () -> Date
  private let inFlight = Mutex(0)

  /// - Parameters:
  ///   - service: The service to answer from, awaited per request, so a request that arrives
  ///     before the service is ready waits for it.
  ///   - now: The clock a `rateLimited` refusal is dated by.
  public init(
    caller: Caller, now: @escaping @Sendable () -> Date = { Date() },
    service: @escaping @Sendable () async -> PolicyService
  ) {
    self.caller = caller
    self.now = now
    self.service = service
  }

  /// Answers `request` through `reply`, once, and tells `served` what was served, for the log.
  public func handle(
    _ request: Data, served: @escaping @Sendable (ServedCall) -> Void = { _ in },
    reply: @escaping @Sendable (Data) -> Void
  ) {
    if request.count > PolicyService.maximumRequestSize {
      return refuse(
        .invalidRequest(
          reason: "The request is larger than \(PolicyService.maximumRequestSize) bytes"),
        served: served, reply: reply)
    }
    let admitted = inFlight.withLock { count in
      guard count < Self.maximumInFlight else { return false }
      count += 1
      return true
    }
    guard admitted else {
      return refuse(
        .rateLimited(retryAt: now().addingTimeInterval(1), retryAfter: 1), served: served,
        reply: reply)
    }
    let caller = caller
    let service = service
    Task {
      let answer = await service().handle(request, caller: caller)
      self.inFlight.withLock { $0 -= 1 }
      served(ServedCall(request: request, response: answer))
      reply(answer)
    }
  }

  /// How many requests wait for an answer now.
  package var inFlightCount: Int { inFlight.withLock { $0 } }

  private func refuse(
    _ error: ControlError, served: @Sendable (ServedCall) -> Void,
    reply: @Sendable (Data) -> Void
  ) {
    let answer = Self.encoded(error)
    served(ServedCall(call: nil, result: .failure(ServedCall.code(of: error))))
    reply(answer)
  }

  static func encoded(_ error: ControlError) -> Data {
    (try? JSONEncoder().encode(ResponseEnvelope(.failure(error))))
      ?? Data(#"{"apiVersion":\#(ControlAPI.apiVersion),"error":{"code":"unavailable"}}"#.utf8)
  }
}

/// What one request was and how it was answered, from closed sets only, so a log line made of it
/// holds nothing a caller chose: the call when it is one this release knows, and `ok` or the
/// error's code.
public struct ServedCall: Hashable, Sendable {
  /// The call, or nil when the request did not name one this release knows.
  public var call: ControlCall?
  public var result: Result

  public enum Result: Hashable, Sendable {
    case ok
    case failure(String)
  }

  public init(call: ControlCall?, result: Result) {
    self.call = call
    self.result = result
  }

  /// Reads the call from `request` and the result from `response`, the bytes the service took and
  /// gave. Neither is trusted: what does not decode is `call` nil, or the result
  /// `undecodableAnswer`.
  public init(request: Data, response: Data) {
    call =
      request.count <= PolicyService.maximumRequestSize
      ? (try? JSONDecoder().decode(CallName.self, from: request)).flatMap {
        ControlCall(rawValue: $0.request.call)
      } : nil
    switch (try? JSONDecoder().decode(ResponseEnvelope.self, from: response))?.result {
    case .success: result = .ok
    case .failure(let error): result = .failure(Self.code(of: error))
    case nil: result = .failure("undecodableAnswer")
    }
  }

  /// The error's code, as the wire names it, for a known one; `unrecognized` for the rest.
  static func code(of error: ControlError) -> String {
    switch error {
    case .notPermitted: "notPermitted"
    case .notFound: "notFound"
    case .alreadyExists: "alreadyExists"
    case .revisionConflict: "revisionConflict"
    case .tooManyProposals: "tooManyProposals"
    case .notPending: "notPending"
    case .invalidRequest: "invalidRequest"
    case .unavailable: "unavailable"
    case .storeUnavailable: "storeUnavailable"
    case .rateLimited: "rateLimited"
    case .agentAccessOff: "agentAccessOff"
    case .unsupportedVersion: "unsupportedVersion"
    case .unsupportedCall: "unsupportedCall"
    case .unrecognized: "unrecognized"
    case .undecodableAnswer: "undecodableAnswer"
    }
  }

  /// `getStatus ok`, or `addRule notPermitted`; `unknown` for a call this release does not know.
  public var text: String {
    let name = call?.rawValue ?? "unknown"
    return switch result {
    case .ok: "\(name) ok"
    case .failure(let code): "\(name) \(code)"
    }
  }

  private struct CallName: Decodable {
    struct Request: Decodable {
      let call: String
    }
    let request: Request
  }
}
