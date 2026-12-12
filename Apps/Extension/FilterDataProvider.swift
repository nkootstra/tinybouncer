import ExtensionLogic
import Foundation
import IdentityResolver
import Network
import NetworkExtension
import os

/// The content filter. In the `shadow` stage, the default, it drops flows to
/// `DevelopmentFilter.blockedDomain`, allows everything else and logs what the rules would do; in
/// `enforce` it drops the flows a deny rule matches instead (see `FlowMonitor`). Every path that is
/// not a clear match allows the flow, so a fault here leaves the network working.
final class FilterDataProvider: NEFilterDataProvider {
  private let logger = Logger(subsystem: "com.tinybouncer", category: "filter")
  /// The Info.plist key a build sets to `YES` to start enforcing; see `EnforcementStage`.
  static let enforceKey = "TinyBouncerEnforcePolicy"

  override func startFilter(completionHandler: @escaping @Sendable ((any Error)?) -> Void) {
    let stage = EnforcementStage(
      infoValue: Bundle.main.object(forInfoDictionaryKey: Self.enforceKey))
    FlowMonitor.shared.policy.setStage(stage)
    FlowMonitor.shared.start()
    logger.info("Rules stage: \(stage.rawValue, privacy: .public)")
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
    // Every flow still held for its identity is allowed before the filter goes.
    FlowMonitor.shared.stop()
    completionHandler()
  }

  override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
    // remoteHostname is only known for flows opened by name through Network.framework or
    // URLSession; anything else is allowed by the development filter. The rules also take the
    // host of the flow's URL when the system gives one; no packet is read for a name.
    let socketFlow = flow as? NEFilterSocketFlow
    let hostname = socketFlow?.remoteHostname
    let developmentDrops =
      socketFlow != nil && DevelopmentFilter.shouldDrop(remoteHostname: hostname)
    let answer = decide(
      flow, socketFlow: socketFlow, hostname: hostname ?? flow.url?.host,
      developmentDrops: developmentDrops)
    switch answer {
    case .hold:
      return .pause()
    case .verdict(let verdict):
      if developmentDrops, verdict == .drop {
        logger.info("Dropped a flow to \(hostname ?? "", privacy: .private)")
      }
      return verdict == .drop ? .drop() : .allow()
    }
  }

  /// A paused flow and the provider that resumes it. The system hands both to the filter and
  /// they are not marked `Sendable`; the monitor resumes each flow once, from one of its queues.
  private struct HeldFlow: @unchecked Sendable {
    let provider: FilterDataProvider
    let flow: NEFilterFlow

    func resume(_ verdict: FlowVerdict) {
      provider.resumeFlow(
        flow,
        with: verdict == .drop ? NEFilterNewFlowVerdict.drop() : NEFilterNewFlowVerdict.allow())
    }
  }

  /// Copies plain values out of `flow` and hands them to the flow monitor, which decides at once.
  private func decide(
    _ flow: NEFilterFlow, socketFlow: NEFilterSocketFlow?, hostname: String?,
    developmentDrops: Bool
  ) -> FlowMonitor.Answer {
    let appToken = flow.sourceAppAuditToken
    let processToken = flow.sourceProcessAuditToken
    let token = appToken.flatMap(AuditToken.init)
    let endpoint = socketFlow?.remoteFlowEndpoint
    let direction = Self.direction(flow.direction)
    let socketProtocol = socketFlow?.socketProtocol ?? 0
    let remotePort = endpoint.flatMap(Self.port)
    let remote = endpoint.flatMap(Self.address)
    let record = FlowRecord(
      time: Date(), direction: direction, socketProtocol: socketProtocol, remotePort: remotePort,
      hasHostname: hostname?.isEmpty == false, verdict: .allow, identity: .pending,
      onBehalfOfApp: processToken != nil && processToken != appToken,
      hostname: hostname, remoteAddress: remote)
    let facts = FlowFacts(
      direction: direction, socketProtocol: socketProtocol, remoteHostname: hostname,
      remoteHost: remote, remotePort: remotePort,
      localPort: socketFlow?.localFlowEndpoint.flatMap(Self.port),
      effectiveUserID: token?.fields.effectiveUserID)
    // Only a socket flow is held: the system documents the pause for TCP and UDP, and it gives
    // no other kind on macOS.
    var resume: (@Sendable (FlowVerdict) -> Void)?
    if let socketFlow {
      let held = HeldFlow(provider: self, flow: socketFlow)
      resume = { held.resume($0) }
    }
    return FlowMonitor.shared.decide(
      record, facts: facts, token: token, developmentDrops: developmentDrops, hostname: hostname,
      remote: remote, flowID: flow.identifier, resume: resume)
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

  /// The remote address or host as text: for the log, where it is private, and for the rules,
  /// which read an address from it.
  private static func address(_ endpoint: Network.NWEndpoint) -> String? {
    guard case .hostPort(let host, _) = endpoint else { return nil }
    return "\(host)"
  }
}
