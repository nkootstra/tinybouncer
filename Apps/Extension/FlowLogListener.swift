import ExtensionLogic
import Foundation
import Security
import Synchronization
import TinyBouncerClient
import os

/// Serves the extension's XPC endpoints on the Mach service the system registers for it under
/// `NEMachServiceName`: a door (`PeerDoor`) that admits the app and the embedded tools of the
/// same team and hands each the endpoint for the identifier it names, `FlowLogService` for the
/// app and `ControlXPCService` for the tools (`ControlListener`).
///
/// Every listener sets a code-signing requirement on its connections, which the system checks
/// against the peer's audit token on every message, invalidating the connection when it fails;
/// the extension never looks a peer up itself. The recent-flows interface takes no arguments, so
/// nothing a peer sends there is read. Without a team in the service name, as in an unsigned
/// build, or with a requirement that does not compile, nothing is served.
///
/// Logs, category `xpc`: each connection accepted at the door and each endpoint handed out, and
/// for every endpoint connection its first message, which the system delivers only once the
/// requirement held, and its end, with whether any message arrived.
final class FlowLogListener: NSObject, NSXPCListenerDelegate {
  private let door: NSXPCListener
  private let requirement: String
  private let flows: EndpointListener
  private let control: ControlListener
  static let logger = Logger(subsystem: "com.tinybouncer", category: "xpc")

  private init(
    door: NSXPCListener, requirement: String, flows: EndpointListener, control: ControlListener
  ) {
    self.door = door
    self.requirement = requirement
    self.flows = flows
    self.control = control
  }

  /// Starts the listeners; keep the result for as long as they should serve, as each listener
  /// holds its delegate weakly.
  static func start() -> FlowLogListener? {
    guard let name = machServiceName() else {
      logger.error("Not serving: NEMachServiceName is missing from Info.plist")
      return nil
    }
    guard let teamID = PeerRequirement.teamID(fromMachServiceName: name),
      let doorRequirement = PeerDoor.doorRequirement(teamID: teamID),
      let flowsRequirement = PeerDoor.requirement(for: .flows, teamID: teamID)
    else {
      logger.error("Not serving: no team id in the Mach service name \(name, privacy: .public)")
      return nil
    }
    // A malformed requirement would stop the process in setCodeSigningRequirement.
    guard compiles(doorRequirement), compiles(flowsRequirement) else { return nil }
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    guard
      let control = ControlListener(teamID: teamID, productVersion: version ?? "unknown")
    else { return nil }
    let flows = EndpointListener(
      name: "flows", requirement: flowsRequirement,
      interface: NSXPCInterface(with: FlowLogService.self)
    ) { delivery in FlowLogExporter(delivery: delivery) }
    let server = FlowLogListener(
      door: NSXPCListener(machServiceName: name), requirement: doorRequirement, flows: flows,
      control: control)
    server.door.delegate = server
    server.door.resume()
    logger.log("Serving the door on \(name, privacy: .public)")
    return server
  }

  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
    -> Bool
  {
    let pid = connection.processIdentifier
    connection.setCodeSigningRequirement(requirement)
    connection.exportedInterface = NSXPCInterface(with: ExtensionDoorService.self)
    connection.exportedObject = DoorExporter(flows: flows, control: control, pid: pid)
    connection.invalidationHandler = {
      Self.logger.debug("A door connection ended, pid \(pid, privacy: .public)")
    }
    connection.resume()
    Self.logger.log("Door connection accepted, pid \(pid, privacy: .public)")
    return true
  }

  static func compiles(_ requirement: String) -> Bool {
    var compiled: SecRequirement?
    let status = SecRequirementCreateWithString(requirement as CFString, [], &compiled)
    guard status == errSecSuccess, compiled != nil else {
      logger.error("Not serving: requirement refused, status \(status, privacy: .public)")
      return false
    }
    return true
  }

  private static func machServiceName() -> String? {
    let keys = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
    return keys?["NEMachServiceName"] as? String
  }
}

/// Hands out an endpoint for the identifier a peer names. The name only chooses the endpoint;
/// each endpoint's own requirement decides whether the peer gets past it.
private final class DoorExporter: NSObject, ExtensionDoorService, Sendable {
  private let flows: EndpointListener
  private let control: ControlListener
  private let pid: pid_t

  init(flows: EndpointListener, control: ControlListener, pid: pid_t) {
    self.flows = flows
    self.control = control
    self.pid = pid
  }

  func endpoint(
    forIdentifier signingIdentifier: String,
    reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void
  ) {
    let endpoint = PeerDoor.endpoint(forIdentifier: signingIdentifier)
    let listener: EndpointListener? =
      switch endpoint {
      case .flows: flows
      case .control(let peer): control.listener(for: peer)
      case nil: nil
      }
    // The name is logged only when it is one of ours: anything else is the peer's own text.
    FlowLogListener.logger.log(
      "Door pid=\(self.pid, privacy: .public) asked for \(listener?.name ?? "an unknown identifier", privacy: .public)"
    )
    reply(listener?.endpoint)
  }
}

/// Counts the messages one endpoint connection delivered; the first is logged.
final class Delivery: Sendable {
  private let count = Mutex(0)
  private let name: String
  private let session: UUID

  init(name: String, session: UUID) {
    self.name = name
    self.session = session
  }

  var delivered: Int { count.withLock { $0 } }

  func message() {
    let first = count.withLock { count in
      count += 1
      return count == 1
    }
    if first {
      FlowLogListener.logger.log(
        "Endpoint \(self.name, privacy: .public) session=\(self.session.uuidString, privacy: .public): first message delivered, the requirement held"
      )
    }
  }
}

/// An anonymous listener whose connections must meet `requirement`, each exporting what
/// `exported` makes. Unchecked only for the listener and the interface, which are set up once,
/// before the listener resumes, and only read after.
final class EndpointListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  let name: String
  private let listener: NSXPCListener
  private let requirement: String
  private let interface: NSXPCInterface
  private let exported: @Sendable (Delivery) -> NSObject

  init(
    name: String, requirement: String, interface: NSXPCInterface,
    exported: @escaping @Sendable (Delivery) -> NSObject
  ) {
    self.name = name
    self.requirement = requirement
    self.interface = interface
    self.exported = exported
    listener = NSXPCListener.anonymous()
    super.init()
    listener.setConnectionCodeSigningRequirement(requirement)
    listener.delegate = self
    listener.resume()
  }

  var endpoint: NSXPCListenerEndpoint { listener.endpoint }

  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
    -> Bool
  {
    let session = UUID()
    let pid = connection.processIdentifier
    let delivery = Delivery(name: name, session: session)
    connection.setCodeSigningRequirement(requirement)
    connection.exportedInterface = interface
    connection.exportedObject = exported(delivery)
    let name = name
    connection.invalidationHandler = {
      if delivery.delivered == 0 {
        FlowLogListener.logger.error(
          "Endpoint \(name, privacy: .public) session=\(session.uuidString, privacy: .public) ended before any message: the requirement failed or the peer quit"
        )
      } else {
        FlowLogListener.logger.log(
          "Endpoint \(name, privacy: .public) session=\(session.uuidString, privacy: .public) ended after \(delivery.delivered, privacy: .public) messages"
        )
      }
    }
    connection.resume()
    FlowLogListener.logger.log(
      "Endpoint \(name, privacy: .public) connection accepted pid=\(pid, privacy: .public) session=\(session.uuidString, privacy: .public)"
    )
    return true
  }
}

/// Answers the app from the flow monitor; changes nothing.
private final class FlowLogExporter: NSObject, FlowLogService, Sendable {
  private let delivery: Delivery

  init(delivery: Delivery) {
    self.delivery = delivery
  }

  func recentFlows(reply: @escaping @Sendable (Data) -> Void) {
    delivery.message()
    reply((try? FlowMonitor.shared.snapshot().encoded()) ?? Data())
  }
}
