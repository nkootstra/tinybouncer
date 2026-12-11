/// What the window says about its connection to the extension, decided from both what the last
/// call left and what Setup shows, so the two never contradict each other: while Setup shows the
/// extension serving and no call got through yet, that is a passing state, not "not running".
public struct ConnectionWords: Equatable, Sendable {
  public let headline: String
  /// What it means and what the person can do; nil when there is nothing to add.
  public let detail: String?
  /// Whether this is a passing state the app is still working through.
  public let isConnecting: Bool

  public static let cannotConnect = "Cannot connect to the extension"

  /// `gaveUp` is whether retries failed for a while (`ConnectionRetry.hasGivenUp`).
  public init(_ state: ConnectionState, setup: SetupProgress, gaveUp: Bool) {
    guard state == .notReached, setup.extensionServes else {
      headline = state.headline
      detail = state.detail
      isConnecting = state == .checking
      return
    }
    if StaleDoor.applies(state, setup: setup, gaveUp: gaveUp) {
      headline = StaleDoor.headline
      detail = StaleDoor.detail
      isConnecting = false
    } else if case .updating = setup.update {
      headline = ConnectionState.checking.headline
      detail = "The filter is being updated; the app connects once the new extension runs."
      isConnecting = true
    } else if !gaveUp {
      headline = ConnectionState.checking.headline
      detail =
        "Setup shows the filter on; the extension may still be starting, as after an"
        + " update. The app tries again by itself."
      isConnecting = true
    } else {
      headline = Self.cannotConnect
      detail =
        "Setup shows the filter on, but the extension has not answered this app after"
        + " several tries; the app keeps trying. The extension's xpc log says whether it turned"
        + " this app away. If it did, install the app and its extension from the same build."
      isConnecting = false
    }
  }
}
