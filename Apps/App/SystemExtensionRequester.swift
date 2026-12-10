import AppLogic
import Foundation
import SystemExtensions

/// Submits requests about the system extension and reports their progress on the main actor.
final class SystemExtensionRequester: NSObject, OSSystemExtensionRequestDelegate {
  enum Kind: Sendable {
    case activate, deactivate, properties
  }

  enum Event: Sendable {
    case needsUserApproval
    case replacing(old: String, new: String)
    /// What the system said about the installed copies of the extension.
    case found([SetupProgress.Copy])
    case finished(completesAfterReboot: Bool)
    case failed(domain: String, code: Int, description: String)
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
          SetupProgress.Copy(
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
    let error = error as NSError
    deliver(
      .failed(domain: error.domain, code: error.code, description: error.localizedDescription))
  }

  /// The requests are made with the main queue, so the system calls back on the main thread.
  private func deliver(_ event: Event) {
    let kind = kind
    let report = report
    MainActor.assumeIsolated { report(kind, event) }
  }
}

/// What the system said changed about the extension.
enum ExtensionWorkspaceChange: Sendable {
  /// Validated and allowed by the person to run.
  case enabled
  /// Turned off, or installed and not yet turned on.
  case disabled
  /// Deactivated and about to be uninstalled.
  case inactive
}

/// Reports changes to this app's extension, such as the person turning it on in System Settings,
/// so an install that waits for approval goes on without a click. macOS 15.1 and later; before,
/// the app looks the extension up every few seconds instead.
@available(macOS 15.1, *)
final class ExtensionWorkspaceObserver: NSObject, OSSystemExtensionsWorkspaceObserver {
  private let report: @MainActor @Sendable (ExtensionWorkspaceChange) -> Void

  /// Nil when the system refuses the observer.
  init?(report: @escaping @MainActor @Sendable (ExtensionWorkspaceChange) -> Void) {
    self.report = report
    super.init()
    do {
      try OSSystemExtensionsWorkspace.shared.addObserver(self)
    } catch {
      return nil
    }
  }

  func systemExtensionWillBecomeEnabled(_ info: OSSystemExtensionInfo) {
    deliver(.enabled, about: info)
  }

  func systemExtensionWillBecomeDisabled(_ info: OSSystemExtensionInfo) {
    deliver(.disabled, about: info)
  }

  func systemExtensionWillBecomeInactive(_ info: OSSystemExtensionInfo) {
    deliver(.inactive, about: info)
  }

  /// The SDK does not say on which queue these arrive, so the report hops to the main actor.
  private func deliver(_ change: ExtensionWorkspaceChange, about info: OSSystemExtensionInfo) {
    guard info.bundleIdentifier == SystemExtensionRequester.extensionIdentifier else { return }
    let report = report
    Task { @MainActor in report(change) }
  }
}
