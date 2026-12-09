import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerService

/// The fake system extension: a `PolicyService` in this process, reached through the same JSON
/// envelopes as the real one.
///
/// The caller is fixed when the transport is made, the way the real extension decides it from the
/// caller's code signature.
public struct InProcessTransport: ControlTransport {
  private let service: PolicyService
  private let caller: Caller

  public init(service: PolicyService, caller: Caller) {
    self.service = service
    self.caller = caller
  }

  public func send(_ request: Data) async throws(ControlError) -> Data {
    await service.handle(request, caller: caller)
  }
}

extension ControlClient {
  /// A client of a fake extension in this process serving `state`, which answers `kind` as the
  /// caller `kind.fakeCaller`.
  public static func fake(_ kind: CallerKind, state: PolicyState = .demo) -> ControlClient {
    fake(kind.fakeCaller, state: state)
  }

  /// A client of a fake extension in this process serving `state`, which answers as `caller`.
  public static func fake(_ caller: Caller, state: PolicyState = .demo) -> ControlClient {
    ControlClient(
      transport: InProcessTransport(service: PolicyService(state: state), caller: caller))
  }
}

extension CallerKind {
  /// The caller the fake extension sees for each executable, standing in for the real extension's
  /// decision from the caller's code signature. The MCP server is always an agent; the CLI is
  /// capped at agent until it can ask a person to confirm a higher role.
  public var fakeCaller: Caller {
    switch self {
    case .cli: Caller(role: .agent, name: "cli")
    case .mcp: Caller(role: .agent, name: "mcp")
    }
  }
}
