import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerService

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

extension ControlClient {
  /// A client of a fake extension in this process serving `state`, which answers as `role`.
  public static func fake(role: CallerRole, state: PolicyState = .demo) -> ControlClient {
    ControlClient(transport: InProcessTransport(service: PolicyService(state: state), role: role))
  }
}

extension CallerKind {
  /// The role the fake extension gives each executable, standing in for the real extension's
  /// decision from the caller's code signature. The MCP server is always an agent; the CLI is
  /// capped at agent until it can ask a person to confirm a higher role.
  public var fakeRole: CallerRole {
    switch self {
    case .cli, .mcp: .agent
    }
  }
}
