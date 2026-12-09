import ExtensionLogic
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
    guard let socketFlow = flow as? NEFilterSocketFlow,
      DevelopmentFilter.shouldDrop(remoteHostname: socketFlow.remoteHostname)
    else { return .allow() }
    logger.info("Dropped a flow to \(socketFlow.remoteHostname ?? "", privacy: .private)")
    return .drop()
  }
}
