import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerClient
import TinyBouncerService
import os

/// Serves the whole Control API from the extension's one `PolicyService` (`ServiceHost`) to the
/// app and the `tinybouncer` tool and MCP server it embeds: one endpoint per `ControlGrant`, whose
/// requirement names exactly that grant's peer, so the caller each request is answered as, role
/// included, is the one the system checked the connection against, as the access the peer asked
/// for. Every request goes to the service as bytes (`ControlConnection`), which checks its size,
/// version and the role before anything else.
///
/// Logs, category `service`: each connection with the kind and role it is given, and each call
/// served by name and result code, refusals as errors. No request content and nothing a peer
/// chose is logged.
final class ControlListener: Sendable {
  private let listeners: [ControlGrant: EndpointListener]

  /// Nil when a requirement does not compile.
  init?(teamID: String, host: ServiceHost) {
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
        ServiceHost.logger.log(
          "\(ServiceLog.connected(grant, session: delivery.session, pid: delivery.pid), privacy: .public)"
        )
        return ControlExporter(
          connection: ControlConnection(caller: caller) { await host.service() }, grant: grant,
          delivery: delivery)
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

/// Hands each request to its connection and returns at once; the answer comes later.
private final class ControlExporter: NSObject, ControlXPCService, Sendable {
  private let connection: ControlConnection
  private let grant: ControlGrant
  private let delivery: Delivery

  init(connection: ControlConnection, grant: ControlGrant, delivery: Delivery) {
    self.connection = connection
    self.grant = grant
    self.delivery = delivery
  }

  func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
    delivery.message()
    let grant = grant
    let session = delivery.session
    connection.handle(
      request,
      served: { served in
        let line = ServiceLog.served(served, grant, session: session)
        if ServiceLog.isRefusal(served) {
          ServiceHost.logger.error("\(line, privacy: .public)")
        } else {
          ServiceHost.logger.log("\(line, privacy: .public)")
        }
      }, reply: reply)
  }
}
