import ControlAPI
import Foundation
import TinyBouncerCore

/// The service behind the Control API: reads a request envelope and writes the response envelope.
///
/// The host that receives the bytes, such as the system extension's XPC listener or the in-process
/// fake, decides who the caller is and passes it in as a `Caller`; a request has no say in it.
public actor PolicyService {
  /// The largest request envelope, in bytes, the service reads. Every request today is far
  /// smaller; the cap keeps a hostile caller from making the service parse megabytes.
  public static let maximumRequestSize = 64 * 1024

  private var state: PolicyState
  private let now: @Sendable () -> Date
  private let newID: @Sendable () -> UUID

  /// - Parameters:
  ///   - now: The clock the service dates what it makes by. Tests pass a fixed one.
  ///   - newID: Where the ids of what the service makes come from. Tests pass a counter.
  public init(
    state: PolicyState,
    now: @escaping @Sendable () -> Date = { Date() },
    newID: @escaping @Sendable () -> UUID = { UUID() }
  ) {
    self.state = state
    self.now = now
    self.newID = newID
  }

  /// Answers one encoded `RequestEnvelope` from `caller` with an encoded `ResponseEnvelope`.
  ///
  /// Never throws: oversized or unreadable input becomes `invalidRequest`, another API version
  /// becomes `unsupportedVersion`, a call this version does not know becomes `unsupportedCall`,
  /// and a request above the caller's role becomes `notPermitted` before the service looks at its
  /// parameters.
  public func handle(_ bytes: Data, caller: Caller) -> Data {
    encode(ResponseEnvelope(answer(bytes, role: caller.role)))
  }

  private func answer(_ bytes: Data, role: CallerRole) -> Result<ControlResponse, ControlError> {
    guard bytes.count <= Self.maximumRequestSize else {
      return .failure(
        .invalidRequest(reason: "The request is larger than \(Self.maximumRequestSize) bytes"))
    }
    let request: ControlRequest
    do {
      request = try JSONDecoder().decode(RequestEnvelope.self, from: bytes).request
    } catch let error as ControlError {
      return .failure(error)
    } catch {
      // A fixed reason: decoder messages differ by platform and can echo the caller's input.
      return .failure(
        .invalidRequest(reason: "The request is not a valid Control API request envelope"))
    }
    guard request.isPermitted(role: role) else {
      return .failure(.notPermitted(requiredRole: .known(request.minimumRole)))
    }
    return answer(request)
  }

  // No default case: a new call does not compile until it is answered here, which is what keeps
  // `getCapabilities` truthful.
  private func answer(_ request: ControlRequest) -> Result<ControlResponse, ControlError> {
    switch request {
    case .getStatus:
      .success(
        .status(
          FirewallStatus(
            filter: state.filter, mode: state.mode, activeProfile: state.activeProfile,
            extensionHealth: state.extensionHealth, productVersion: state.productVersion)))
    case .getVersion:
      .success(.version(ServiceVersion(productVersion: state.productVersion)))
    case .getCapabilities:
      .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases))))
    case .listRules(let query):
      .success(.rules(state.rules.filter(query.passes).sorted(by: Self.listOrder)))
    case .getRule(let id):
      state.rules.first { $0.id == id }.map { .success(.rule($0)) } ?? .failure(.notFound)
    }
  }

  /// `listRules` answers oldest rule first; rules created in the same second go by id, so the same
  /// rules always come back in the same order.
  private static func listOrder(_ lhs: Rule, _ rhs: Rule) -> Bool {
    if lhs.createdAt != rhs.createdAt { return lhs.createdAt < rhs.createdAt }
    return lhs.id.uuidString < rhs.id.uuidString
  }

  private func encode(_ envelope: ResponseEnvelope) -> Data {
    do {
      return try JSONEncoder().encode(envelope)
    } catch {
      // Unreachable with today's types; answering beats crashing the process that filters traffic.
      return Data(#"{"apiVersion":\#(ControlAPI.apiVersion),"error":{"code":"unavailable"}}"#.utf8)
    }
  }
}

extension RuleQuery {
  fileprivate func passes(_ rule: Rule) -> Bool {
    (action.map { $0 == rule.definition.action } ?? true)
      && (origin.map { $0 == rule.origin } ?? true)
      && (enabled.map { $0 == rule.enabled } ?? true)
  }
}
