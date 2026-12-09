import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerService

/// The fake system extension: a `PolicyService` in this process, reached through the same JSON
/// envelopes as the real one.
///
/// The caller is fixed when the transport is made, the way the real extension decides it from the
/// connecting process: one transport is one connection.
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
  /// caller `kind.fakeCaller(session:)` in a session of its own, as the real extension gives each
  /// connection one.
  public static func fake(_ kind: CallerKind, state: PolicyState = .demo) -> ControlClient {
    fake(kind.fakeCaller(session: UUID()), state: state)
  }

  /// A client of a fake extension in this process serving `state`, which answers `kind` as
  /// `kind.fakeCaller(session:)`, with `role` instead of its own when one is given: what
  /// `tinybouncer-demo --as` asks for. The real extension decides the role from the connecting
  /// process; nothing can ask it for one.
  public static func fake(_ kind: CallerKind, role: CallerRole?, state: PolicyState = .demo)
    -> ControlClient
  {
    var caller = kind.fakeCaller(session: UUID())
    if let role { caller.role = role }
    return fake(caller, state: state)
  }

  /// A client of a fake extension in this process serving `state`, which answers as `caller`.
  /// The demo state starts with the demo's audit log, any other state with an empty one.
  public static func fake(_ caller: Caller, state: PolicyState = .demo) -> ControlClient {
    let audit = state == .demo ? PolicyState.demoAudit : []
    return ControlClient(
      transport: InProcessTransport(
        service: PolicyService(state: state, audit: audit), caller: caller))
  }
}

extension CallerKind {
  /// The kind of caller the fake records for this executable, as the real extension will decide
  /// it from the connecting process.
  public var identityKind: CallerIdentity.Kind {
    switch self {
    case .cli: .cli
    case .mcp: .mcp
    }
  }

  /// The caller the fake extension sees for each executable in `session`, standing in for the real
  /// extension's decision from the connecting process. The MCP server is always an agent; the CLI
  /// is capped at agent until it can ask a person to confirm a higher role.
  ///
  /// Every verified and observed value is fictional: no user, signature, process or app here is
  /// real. The real extension will read them from the connecting process, and until it exists
  /// nothing else fills them.
  public func fakeCaller(session: UUID) -> Caller {
    let user = CallerIdentity.User(id: 501, name: "demo")
    let code = CallerIdentity.Code(
      codeID: "EXAMPLE123/org.example.tinybouncer-demo", signingID: "org.example.tinybouncer-demo",
      teamID: "EXAMPLE123", cdhash: "0123456789abcdef0123456789abcdef01234567")
    let path = "/usr/local/bin/tinybouncer-demo"
    let identity =
      switch self {
      case .cli:
        CallerIdentity(
          kind: identityKind, name: "cli", session: session, user: user, code: code,
          observed: CallerIdentity.Observed(
            path: path, pid: 4242,
            launchedBy: [
              CallerIdentity.Executable(path: "/usr/local/bin/example-shell"),
              CallerIdentity.Executable(
                codeID: "EXAMPLE123/com.example.terminal",
                path: "/Applications/Example Terminal.app/Contents/MacOS/Example Terminal"),
            ],
            terminal: true))
      case .mcp:
        CallerIdentity(
          kind: identityKind, name: "mcp", session: session, user: user, code: code,
          observed: CallerIdentity.Observed(
            path: path, pid: 4243,
            launchedBy: [
              CallerIdentity.Executable(
                codeID: "EXAMPLE123/com.example.agent",
                path: "/Applications/Example Agent.app/Contents/MacOS/Example Agent")
            ],
            terminal: false))
      }
    return Caller(role: .agent, identity: identity)
  }
}
