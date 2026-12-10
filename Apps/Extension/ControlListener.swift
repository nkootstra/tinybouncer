import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerClient
import TinyBouncerService
import os

/// Serves the Control API's `ControlEndpoint.servedCalls`, `getVersion` only, to the `tinybouncer`
/// tool and the MCP server embedded in the app: one endpoint per `ControlPeer`, whose requirement
/// names exactly that peer, so the caller each request is answered as, role included, is the one
/// the system checked the connection against. Every peer is a `reader` for now.
final class ControlListener: Sendable {
  private let listeners: [ControlPeer: EndpointListener]

  /// Only `getVersion` reaches the service, which answers it from `productVersion`; nothing else
  /// of this state is ever read. Nil when a requirement does not compile.
  init?(teamID: String, productVersion: String) {
    let service = PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: productVersion))
    var listeners: [ControlPeer: EndpointListener] = [:]
    for peer in ControlPeer.allCases {
      guard let requirement = PeerDoor.requirement(for: .control(peer), teamID: teamID),
        FlowLogListener.compiles(requirement)
      else { return nil }
      listeners[peer] = EndpointListener(
        name: "control.\(peer.name)", requirement: requirement,
        interface: NSXPCInterface(with: ControlXPCService.self)
      ) { delivery in
        let caller = Caller(
          role: peer.role,
          identity: CallerIdentity(
            kind: peer.kind, name: peer.name, session: UUID(),
            code: CallerIdentity.Code(signingID: peer.rawValue, teamID: teamID)))
        FlowLogListener.logger.log(
          "Control caller \(peer.name, privacy: .public) role=\(peer.role.rawValue, privacy: .public) session=\(caller.identity.session.uuidString, privacy: .public)"
        )
        return ControlExporter(service: service, caller: caller, delivery: delivery)
      }
    }
    self.listeners = listeners
  }

  func listener(for peer: ControlPeer) -> EndpointListener? {
    listeners[peer]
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
