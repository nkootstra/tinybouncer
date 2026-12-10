import ExtensionLogic
import Foundation
import IdentityResolver
import Network
import NetworkExtension
import os

/// The development content filter: drops flows to `DevelopmentFilter.blockedDomain` and allows
/// everything else. Every path that is not a clear match allows the flow, so a fault here leaves
/// the network working.
final class FilterDataProvider: NEFilterDataProvider {
  private let logger = Logger(subsystem: "com.tinybouncer", category: "filter")

  override func startFilter(completionHandler: @escaping @Sendable ((any Error)?) -> Void) {
    // No rules and the default action filterData: every flow the system filters reaches
    // handleNewFlow. These are also the settings the system uses when none are applied.
    let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
    let logger = logger
    apply(settings) { error in
      if let error {
        logger.error(
          "Could not apply the filter settings: \(error.localizedDescription, privacy: .public)")
      } else {
        logger.info("Filter started")
      }
      completionHandler(error)
    }
  }

  override func stopFilter(
    with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void
  ) {
    logger.info("Filter stopped, reason \(reason.rawValue, privacy: .public)")
    completionHandler()
  }

  override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
    // remoteHostname is only known for flows opened by name through Network.framework or
    // URLSession; anything else is allowed.
    let socketFlow = flow as? NEFilterSocketFlow
    let hostname = socketFlow?.remoteHostname
    let drops = socketFlow != nil && DevelopmentFilter.shouldDrop(remoteHostname: hostname)
    if drops {
      logger.info("Dropped a flow to \(hostname ?? "", privacy: .private)")
    }
    // Decided above; identity is only observed and never changes or delays the verdict.
    observe(flow, socketFlow: socketFlow, hostname: hostname, verdict: drops ? .drop : .allow)
    return drops ? .drop() : .allow()
  }

  /// Copies plain values out of `flow` and hands them to the flow monitor, which returns at once.
  private func observe(
    _ flow: NEFilterFlow, socketFlow: NEFilterSocketFlow?, hostname: String?,
    verdict: FlowVerdict
  ) {
    let appToken = flow.sourceAppAuditToken
    let processToken = flow.sourceProcessAuditToken
    let endpoint = socketFlow?.remoteFlowEndpoint
    let record = FlowRecord(
      time: Date(), direction: Self.direction(flow.direction),
      socketProtocol: socketFlow?.socketProtocol ?? 0, remotePort: endpoint.flatMap(Self.port),
      hasHostname: hostname?.isEmpty == false, verdict: verdict, identity: .pending,
      onBehalfOfApp: processToken != nil && processToken != appToken)
    FlowMonitor.shared.observe(
      record, token: appToken.flatMap(AuditToken.init), hostname: hostname,
      remote: endpoint.flatMap(Self.address))
  }

  private static func direction(_ direction: NETrafficDirection) -> FlowDirection {
    switch direction {
    case .outbound: .outbound
    case .inbound: .inbound
    default: .unknown
    }
  }

  private static func port(_ endpoint: Network.NWEndpoint) -> UInt16? {
    guard case .hostPort(_, let port) = endpoint else { return nil }
    return port.rawValue
  }

  /// The remote address or host as text, for the log only, where it is private.
  private static func address(_ endpoint: Network.NWEndpoint) -> String? {
    guard case .hostPort(let host, _) = endpoint else { return nil }
    return "\(host)"
  }
}
