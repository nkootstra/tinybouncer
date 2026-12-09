import ControlAPI
import Foundation
import TinyBouncerService

/// Carries an encoded request envelope to the service and brings back the encoded response
/// envelope. Failing to reach the service is `ControlError.unavailable`.
public protocol ControlTransport: Sendable {
  func send(_ request: Data) async throws(ControlError) -> Data
}

/// The fake system extension: a `PolicyService` in this process, reached through the same JSON
/// envelopes as the real one.
///
/// The caller's role is fixed when the transport is made, the way the real extension fixes it from
/// the caller's code signature.
public struct InProcessTransport: ControlTransport {
  private let service: PolicyService
  private let role: CallerRole

  public init(service: PolicyService, role: CallerRole) {
    self.service = service
    self.role = role
  }

  public func send(_ request: Data) async throws(ControlError) -> Data {
    await service.handle(request, role: role)
  }
}

/// Stands in for the system extension transport, which does not exist yet.
struct UnavailableTransport: ControlTransport {
  func send(_ request: Data) async throws(ControlError) -> Data {
    throw .unavailable
  }
}
