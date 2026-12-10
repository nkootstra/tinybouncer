import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerClient
import TinyBouncerService
import os

/// Serves the Control API's `ControlEndpoint.servedCalls`, `getVersion` only, to the app and the
/// `tinybouncer` tool and MCP server it embeds: one endpoint per `ControlGrant`, whose requirement
/// names exactly that grant's peer, so the caller each request is answered as, role included, is
/// the one the system checked the connection against and the access the peer asked for.
final class ControlListener: Sendable {
  private let listeners: [ControlGrant: EndpointListener]

  /// Only `getVersion` reaches the service, which answers it from `productVersion`; nothing else
  /// of this state is ever read. Nil when a requirement does not compile.
  init?(teamID: String, productVersion: String) {
    let service = PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: productVersion))
    var listeners: [ControlGrant: EndpointListener] = [:]
    for grant in ControlGrant.all {
      guard let requirement = PeerDoor.requirement(for: .control(grant), teamID: teamID),
        FlowLogListener.compiles(requirement)
      else { return nil }
      listeners[grant] = EndpointListener(
        name: grant.label, requirement: requirement,
        interface: NSXPCInterface(with: ControlXPCService.self)
      ) { delivery in
        let caller = Caller(
          role: grant.role,
          identity: grant.identity(
            session: delivery.session, teamID: teamID, user: Self.user(delivery.userID),
            pid: Int(delivery.pid)))
        FlowLogListener.logger.log(
          "Control caller \(grant.label, privacy: .public) kind=\(grant.kind.rawValue, privacy: .public) role=\(grant.role.rawValue, privacy: .public) session=\(delivery.session.uuidString, privacy: .public)"
        )
        return ControlExporter(service: service, caller: caller, delivery: delivery)
      }
    }
    self.listeners = listeners
  }

  func listener(for grant: ControlGrant) -> EndpointListener? {
    listeners[grant]
  }

  /// The account `id` names, or nil when it has no name. `getpwuid_r`, as listeners run on
  /// several queues.
  private static func user(_ id: uid_t) -> CallerIdentity.User? {
    var entry = passwd()
    var found: UnsafeMutablePointer<passwd>?
    var buffer = [CChar](repeating: 0, count: 4096)
    guard getpwuid_r(id, &entry, &buffer, buffer.count, &found) == 0, found != nil,
      let name = entry.pw_name
    else { return nil }
    return CallerIdentity.User(id: Int(id), name: String(cString: name))
  }
}

/// Hands each request to the service as `caller`, but for the calls `ControlEndpoint` answers
/// itself.
private final class ControlExporter: NSObject, ControlXPCService, Sendable {
  private let service: PolicyService
  private let caller: Caller
  private let delivery: Delivery

  init(service: PolicyService, caller: Caller, delivery: Delivery) {
    self.service = service
    self.caller = caller
    self.delivery = delivery
  }

  func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
    delivery.message()
    if let refusal = ControlEndpoint.refusal(for: request) {
      reply(refusal)
      return
    }
    let service = service
    let caller = caller
    Task { reply(await service.handle(request, caller: caller)) }
  }
}
