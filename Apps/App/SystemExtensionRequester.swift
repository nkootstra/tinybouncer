import Foundation
import SystemExtensions

/// Submits requests about the system extension and reports their progress on the main actor.
final class SystemExtensionRequester: NSObject, OSSystemExtensionRequestDelegate {
  enum Kind: Sendable {
    case activate, deactivate, properties
  }

  /// What the system said about the installed copies of the extension.
  struct Found: Sendable {
    var version: String
    var isEnabled: Bool
    var isAwaitingUserApproval: Bool
    var isUninstalling: Bool
  }

  enum Event: Sendable {
    case needsUserApproval
    case replacing(old: String, new: String)
    case found([Found])
    case finished(completesAfterReboot: Bool)
    case failed(String)
  }

  static let extensionIdentifier = "com.tinybouncer.app.extension"

  let kind: Kind
  private let report: @MainActor (Kind, Event) -> Void

  /// Submits a request of `kind`; `report` runs for every step until it finishes or fails. Keep
  /// the requester alive until then: the request holds its delegate weakly.
  @MainActor
  init(_ kind: Kind, report: @escaping @MainActor (Kind, Event) -> Void) {
    self.kind = kind
    self.report = report
    super.init()
    let identifier = Self.extensionIdentifier
    let request: OSSystemExtensionRequest =
      switch kind {
      case .activate: .activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
      case .deactivate: .deactivationRequest(forExtensionWithIdentifier: identifier, queue: .main)
      case .properties: .propertiesRequest(forExtensionWithIdentifier: identifier, queue: .main)
      }
    request.delegate = self
    OSSystemExtensionManager.shared.submitRequest(request)
  }

  /// A rebuilt extension with a new version replaces the one that is active.
  func request(
    _ request: OSSystemExtensionRequest,
    actionForReplacingExtension existing: OSSystemExtensionProperties,
    withExtension ext: OSSystemExtensionProperties
  ) -> OSSystemExtensionRequest.ReplacementAction {
    deliver(
      .replacing(
        old: "\(existing.bundleShortVersion) (\(existing.bundleVersion))",
        new: "\(ext.bundleShortVersion) (\(ext.bundleVersion))"))
    return .replace
  }

  func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
    deliver(.needsUserApproval)
  }

  func request(
    _ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]
  ) {
    deliver(
      .found(
        properties.map {
          Found(
            version: "\($0.bundleShortVersion) (\($0.bundleVersion))", isEnabled: $0.isEnabled,
            isAwaitingUserApproval: $0.isAwaitingUserApproval, isUninstalling: $0.isUninstalling)
        }))
  }

  func request(
    _ request: OSSystemExtensionRequest,
    didFinishWithResult result: OSSystemExtensionRequest.Result
  ) {
    deliver(.finished(completesAfterReboot: result == .willCompleteAfterReboot))
  }

  func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
    deliver(.failed(error.localizedDescription))
  }

  /// The requests are made with the main queue, so the system calls back on the main thread.
  private func deliver(_ event: Event) {
    let kind = kind
    let report = report
    MainActor.assumeIsolated { report(kind, event) }
  }
}
