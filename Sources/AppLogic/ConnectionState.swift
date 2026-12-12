import ControlAPI
import TinyBouncerClient

/// Whether the app reaches the Control API the system extension serves, in plain words, decided
/// from the last call's outcome. Only `ControlError.unavailable` and the errors that mean the two
/// sides cannot understand each other change it; any other answer, a refusal of one change
/// included, means the extension answered, so the app is connected.
public enum ConnectionState: Hashable, Sendable {
  /// No call has come back yet.
  case checking
  case connected
  /// This copy of the app cannot connect at all: it is not the app signed by a developer team,
  /// such as an unsigned build. It never sends anything.
  case notThisBuild
  /// No connection: the extension is not running, or the system did not let this app through.
  case notReached
  /// The extension answered and refused to serve this app.
  case refused
  /// The extension answered in a way this app cannot read: another release.
  case otherRelease

  /// The state after a call failed with `error`; `reach` is what the transport said about a call
  /// that got no answer.
  public init(after error: ControlError, reach: SystemReachFailure?) {
    switch error {
    case .unavailable: self = reach == .refused ? .refused : .notReached
    case .notPermitted: self = .refused
    case .unsupportedVersion, .unsupportedCall, .unrecognized, .undecodableAnswer:
      self = .otherRelease
    case .notFound, .alreadyExists, .revisionConflict, .tooManyProposals, .notPending,
      .invalidRequest, .storeUnavailable, .rateLimited, .agentAccessOff:
      self = .connected
    }
  }

  public var isConnected: Bool { self == .connected }

  /// A few words for the header.
  public var headline: String {
    switch self {
    case .checking: "Connecting to the extension…"
    case .connected: "Connected to the extension"
    case .notThisBuild: "This copy cannot reach the extension"
    case .notReached: "Extension not running"
    case .refused: "The extension refused this app"
    case .otherRelease: "The extension is from another release"
    }
  }

  /// What it means and what the person can do; nil when there is nothing to add.
  public var detail: String? {
    switch self {
    case .checking, .connected: nil
    case .notThisBuild:
      "Only the app signed by a developer team reaches the extension, and this copy is not, such"
        + " as one built by make app. Proposals, agent access and the policy need a signed build. Open the signed Tiny Bouncer app to use them."
    case .notReached:
      "The extension is not running, or the system did not let this app connect to it. It runs"
        + " once the filter is installed under Setup; its log says which. Install the filter there, or choose Refresh to try again."
    case .refused:
      "The extension answered but would not serve this app. Install the app and its extension"
        + " from the same build."
    case .otherRelease:
      "The extension answered in a way this app cannot read. Install the app and its extension"
        + " from the same build."
    }
  }
}
