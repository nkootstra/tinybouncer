/// What the window says when the extension runs and the app still cannot reach it, because the
/// update left macOS with a connection name that points at the old copy.
///
/// The extension logs that it serves its Mach service, but macOS registers that name, and after a
/// replacement it can keep pointing at the old copy, which only a restart removes (the old copy
/// shows as waiting to be uninstalled). The app does not try to repair it: Apple documents the
/// replacement callback only for a different version, so asking again for the same one changes
/// nothing, and removing or cycling the filter did not help in public reports. It says what to do.
public enum StaleDoor {
  public static let headline = "Restart the Mac to finish the update"

  public static let detail =
    "macOS lost the connection name after the update, so the app cannot reach the extension"
    + " although it runs. Restarting the Mac finishes the update. Your rules and the filter stay."

  /// Whether the cause is the stale name: the extension should serve and an older copy waits to be
  /// uninstalled, but the checks failed in a row (`gaveUp`) with no connection and no replacement
  /// under way.
  public static func applies(
    _ state: ConnectionState, setup: SetupProgress, gaveUp: Bool
  ) -> Bool {
    guard state == .notReached, gaveUp, setup.extensionServes, setup.olderCopyWaiting else {
      return false
    }
    if case .updating = setup.update { return false }
    return true
  }
}
