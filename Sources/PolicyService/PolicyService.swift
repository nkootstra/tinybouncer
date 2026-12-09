import ControlAPI
import Foundation
import TinyBouncerCore

/// The service behind the Control API: reads a request envelope and writes the response envelope.
///
/// The host that receives the bytes, such as the system extension's XPC listener or the in-process
/// fake, decides the caller's role from who the caller is and passes it in; a request has no say
/// in it.
public actor PolicyService {
  /// The largest request envelope, in bytes, the service reads. Every request today is far
  /// smaller; the cap keeps a hostile caller from making the service parse megabytes.
  public static let maximumRequestSize = 64 * 1024

  private let state: PolicyState

  public init(state: PolicyState) {
    self.state = state
  }

  /// Answers one encoded `RequestEnvelope` with an encoded `ResponseEnvelope`.
  ///
  /// Never throws: oversized or unreadable input becomes `invalidRequest`, another API version
  /// becomes `unsupportedVersion`, and a request above `role` becomes `notPermitted` before the
  /// service looks at its parameters.
  public func handle(_ bytes: Data, role: Role) -> Data {
    encode(ResponseEnvelope(answer(bytes, role: role)))
  }

  private func answer(_ bytes: Data, role: Role) -> Result<Response, ControlError> {
    guard bytes.count <= Self.maximumRequestSize else {
      return .failure(
        .invalidRequest(reason: "The request is larger than \(Self.maximumRequestSize) bytes"))
    }
    let request: Request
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
      return .failure(.notPermitted(requiredRole: request.minimumRole))
    }
    return answer(request)
  }

  // No default case: a new call does not compile until it is answered here, which is what keeps
  // `getCapabilities` truthful.
  private func answer(_ request: Request) -> Result<Response, ControlError> {
    switch request {
    case .getStatus:
      .success(
        .status(
          Status(
            filter: state.filter, mode: state.mode, activeProfile: state.activeProfile,
            extensionHealth: state.extensionHealth, productVersion: state.productVersion)))
    case .getVersion:
      .success(.version(Version(productVersion: state.productVersion)))
    case .getCapabilities:
      .success(.capabilities(Capabilities(calls: Set(Call.allCases))))
    case .listRules(let filter):
      .success(.rules(state.rules.filter(filter.passes).sorted(by: Self.listOrder)))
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

extension RuleFilter {
  fileprivate func passes(_ rule: Rule) -> Bool {
    (action.map { $0 == rule.action } ?? true)
      && (origin.map { $0 == rule.origin } ?? true)
      && (enabled.map { $0 == rule.enabled } ?? true)
      && (approved.map { $0 == rule.approved } ?? true)
  }
}
