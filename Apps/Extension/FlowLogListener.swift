import ExtensionLogic
import Foundation
import Security
import os

/// Serves `FlowLogService` on the Mach service the system registers for this extension under
/// `NEMachServiceName`, to the development app only.
///
/// Every connection gets a code-signing requirement before it starts (`PeerRequirement`): the
/// system checks the peer against it on every message and invalidates the connection when it
/// fails, so the exported object answers nobody else. The interface takes no arguments, so
/// nothing a peer sends is read. Without a team in the service name, as in an unsigned build, or
/// with a requirement that does not compile, no listener starts.
final class FlowLogListener: NSObject, NSXPCListenerDelegate {
  private let listener: NSXPCListener
  private let requirement: String
  private static let logger = Logger(subsystem: "com.tinybouncer", category: "xpc")

  private init(listener: NSXPCListener, requirement: String) {
    self.listener = listener
    self.requirement = requirement
  }

  /// Starts the listener; keep the result for as long as it should serve, as the listener holds
  /// its delegate weakly.
  static func start() -> FlowLogListener? {
    guard let name = machServiceName() else {
      logger.error("Not serving recent flows: NEMachServiceName is missing from Info.plist")
      return nil
    }
    guard let teamID = PeerRequirement.teamID(fromMachServiceName: name),
      let requirement = PeerRequirement.text(teamID: teamID)
    else {
      logger.error(
        "Not serving recent flows: no team id in the Mach service name \(name, privacy: .public)")
      return nil
    }
    // A malformed requirement would stop the process in setCodeSigningRequirement.
    var compiled: SecRequirement?
    let status = SecRequirementCreateWithString(requirement as CFString, [], &compiled)
    guard status == errSecSuccess, compiled != nil else {
      logger.error(
        "Not serving recent flows: requirement refused, status \(status, privacy: .public)")
      return nil
    }
    let server = FlowLogListener(
      listener: NSXPCListener(machServiceName: name), requirement: requirement)
    server.listener.delegate = server
    server.listener.resume()
    logger.info("Serving recent flows on \(name, privacy: .public)")
    return server
  }

  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
    -> Bool
  {
    connection.setCodeSigningRequirement(requirement)
    connection.exportedInterface = NSXPCInterface(with: FlowLogService.self)
    connection.exportedObject = FlowLogExporter()
    connection.invalidationHandler = {
      Self.logger.debug("A recent-flows connection ended")
    }
    connection.resume()
    return true
  }

  private static func machServiceName() -> String? {
    let keys = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
    return keys?["NEMachServiceName"] as? String
  }
}

/// Answers the app from the flow monitor; changes nothing.
private final class FlowLogExporter: NSObject, FlowLogService {
  func recentFlows(reply: @escaping @Sendable (Data) -> Void) {
    reply((try? FlowMonitor.shared.snapshot().encoded()) ?? Data())
  }
}
