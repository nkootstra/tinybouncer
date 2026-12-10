/// Uninstall Tiny Bouncer: remove the filter configuration first, so the network is unfiltered at
/// once, then deactivate the system extension, then tell the person the app can go to the Trash.
///
/// Moving the app to the Trash alone was seen to leave the filter on and the extension active, so
/// the app does this before it is thrown away. A pure state machine; the app carries out the
/// commands it returns and reports how each went. A step that fails stops the uninstall there, and
/// clicking Uninstall again starts it over.
public struct UninstallFlow: Equatable, Sendable {
  public enum Phase: Equatable, Sendable {
    case idle
    case removingFilter
    case deactivating
    /// Uninstalled; `restartNeeded` when macOS finishes removing the extension only at the next
    /// restart.
    case done(restartNeeded: Bool)
    /// Stopped because `step` failed.
    case stopped(StepErrors.Step)
  }

  public enum Command: Equatable, Sendable {
    case removeFilter
    case deactivateExtension
  }

  public private(set) var phase: Phase = .idle

  public init() {}

  /// Whether an uninstall is under way.
  public var isRunning: Bool {
    phase == .removingFilter || phase == .deactivating
  }

  /// The person confirmed Uninstall. Nothing while one is under way.
  public mutating func start() -> Command? {
    guard !isRunning else { return nil }
    phase = .removingFilter
    return .removeFilter
  }

  /// The filter configuration is gone, or there was none.
  public mutating func filterRemoved() -> Command? {
    guard phase == .removingFilter else { return nil }
    phase = .deactivating
    return .deactivateExtension
  }

  public mutating func filterRemovalFailed() {
    guard phase == .removingFilter else { return }
    phase = .stopped(.removeFilter)
  }

  public mutating func extensionDeactivated(afterRestart: Bool) {
    guard phase == .deactivating else { return }
    phase = .done(restartNeeded: afterRestart)
  }

  /// The deactivation failed. An extension the system does not know is already gone.
  public mutating func deactivationFailed(_ failure: ExtensionRequestFailure) {
    guard phase == .deactivating else { return }
    phase = failure == .notFound ? .done(restartNeeded: false) : .stopped(.deactivateExtension)
  }

  /// What the app shows about the uninstall, or nil before one.
  public var sentence: String? {
    switch phase {
    case .idle:
      nil
    case .removingFilter:
      "Removing the filter…"
    case .deactivating:
      "Filter removed. Removing the system extension…"
    case .done(restartNeeded: false):
      "Tiny Bouncer is uninstalled. You can now move the app to the Trash."
    case .done(restartNeeded: true):
      "Filter removed. Restart the Mac to finish removing the system extension, then move the app"
        + " to the Trash."
    case .stopped(.removeFilter):
      "Uninstall stopped: the filter could not be removed. Choose Uninstall again, or remove it in"
        + " System Settings > Network > Filters."
    case .stopped:
      "Uninstall stopped: the filter is removed, but the system extension could not be"
        + " deactivated. Choose Uninstall again from the Actions menu."
    }
  }
}

/// Why a request about the system extension failed, from the error's domain and code alone.
public enum ExtensionRequestFailure: Equatable, Sendable {
  /// `OSSystemExtensionErrorExtensionNotFound`.
  case notFound
  /// `OSSystemExtensionErrorUnsupportedParentBundleLocation`: the app is not in /Applications.
  case unsupportedLocation
  case other(description: String)

  /// The value of `OSSystemExtensionErrorDomain`.
  public static let domain = "OSSystemExtensionErrorDomain"

  public init(domain: String, code: Int, description: String) {
    self =
      switch (domain, code) {
      case (Self.domain, 3): .unsupportedLocation
      case (Self.domain, 4): .notFound
      default: .other(description: description)
      }
  }
}
