/// When the app asks macOS to activate the extension and when it saves the filter by itself, so
/// an install that waits for the person's approval goes on once they give it, also after the app
/// was quit and opened again.
///
/// A pure state machine; the app passes in what the system reported and carries out the commands
/// it returns. Two rules keep it from looping:
///
/// - At most one activation request is in flight; a second one would only be superseded.
/// - After an activation fails, or finishes only after a restart, nothing is asked for again by
///   itself until a click or the next launch (`latched`): the look-up after a failure may still
///   find the extension waiting for approval.
/// - Saving the filter needs a permit. A click on Install filter grants one, and so does finding
///   the extension waiting for approval (an install was started). Asking for the save uses it
///   up, and also clears `installPending`, so a quit while macOS asks whether the app may filter
///   network content does not save again at the next launch. Removing the filter or the
///   extension takes the permit back. No sequence of events without a click saves more than once.
/// - A save no click asked for in this run (`saveFilterIfNone`) leaves an existing filter alone, so
///   finishing an upgrade at the next launch does not start the countdown on a filter that was
///   kept.
///
/// - An extension older than the one in the app is replaced by itself (`updateFound`), once per
///   bundled version and run. It takes no save permit, so finishing it saves nothing and starts no
///   countdown: the filter configuration of an extension that was replaced stays as it was. A
///   newer or equal one is left alone; a downgrade is never started without a click.
///
/// `installPending` is meant to be saved, so an install that was started and not finished goes
/// on at the next launch (`init(installPendingFromLastRun:removingUnconfirmedFilter:)`).
public struct InstallFlow: Equatable, Sendable {
  public enum Command: Equatable, Sendable {
    /// Submit an activation request for the extension.
    case activate
    /// Save and enable the filter configuration.
    case saveFilter
    /// The same, unless a filter configuration exists already: an automatic save.
    case saveFilterIfNone
  }

  /// An install was started and the filter has not been saved since.
  public private(set) var installPending: Bool
  /// Whether the next finished activation may save the filter.
  public private(set) var mayAutoSave: Bool
  /// Whether the permit came from a click in this run.
  public private(set) var permitClicked = false
  public private(set) var activationInFlight = false
  /// Whether automatic activation requests are off until a click or the next launch.
  public private(set) var latched = false
  /// Whether the last look-up or request found the extension waiting for approval.
  public private(set) var awaitingApproval = false
  /// Whether macOS was told not to let the app filter network content at the last save, so Try
  /// again may save once.
  public private(set) var saveDenied = false
  public let canActivate: Bool
  /// The bundled version an automatic update was asked for in this run.
  public private(set) var updateRequestedFor: ExtensionVersion?

  /// The app has started. `installPendingFromLastRun` is the saved `installPending`. When the
  /// app is removing a filter nobody kept in the last run, that install is over: the person did
  /// not keep it, so it is not saved again.
  /// `canActivate` is false when the app runs from outside /Applications (`AppLocation`): it
  /// then asks for no activation at all.
  public init(
    installPendingFromLastRun: Bool, removingUnconfirmedFilter: Bool = false,
    canActivate: Bool = true
  ) {
    self.canActivate = canActivate
    let pending = installPendingFromLastRun && !removingUnconfirmedFilter
    installPending = pending
    mayAutoSave = pending
  }

  /// The person clicked Install filter.
  public mutating func installClicked() -> Command? {
    latched = false
    installPending = true
    saveDenied = false
    mayAutoSave = true
    permitClicked = true
    return requestActivation()
  }

  /// A look-up found the extension. Waiting for approval means an install was started, so the
  /// activation is asked for again: the request that waited died with the app that made it.
  public mutating func found(awaitingApproval: Bool, uninstalling: Bool) -> Command? {
    self.awaitingApproval = awaitingApproval
    if uninstalling {
      abandon()
      return nil
    }
    if awaitingApproval {
      installPending = true
      mayAutoSave = true
    }
    return installPending ? requestActivation() : nil
  }

  /// A look-up found the extension `running`, with `update` as the app knows it, and the app
  /// bundles `bundled` (nil when it cannot tell). Asks for an activation only when the running
  /// extension is enabled with a version older than the bundled one, no update is under way or
  /// waiting for a restart, nothing is being uninstalled, and the request was not made already.
  public mutating func updateFound(
    bundled: ExtensionVersion?, running: SetupProgress.Extension, update: SetupProgress.Update,
    uninstalling: Bool
  ) -> Command? {
    guard case .enabled(let described?) = running,
      let current = ExtensionVersion(described: described),
      let bundled, bundled > current, update == .none, !uninstalling,
      updateRequestedFor != bundled, let command = requestActivation()
    else { return nil }
    updateRequestedFor = bundled
    return command
  }

  /// The activation request is waiting for the person's approval.
  public mutating func needsApproval() {
    awaitingApproval = true
  }

  /// The system says the extension was approved. A request in flight finishes by itself; without
  /// one, an install that is still pending asks again.
  public mutating func becameEnabled() -> Command? {
    awaitingApproval = false
    return installPending ? requestActivation() : nil
  }

  /// The activation request finished. `active` is false when it completes only after a restart;
  /// the install then stays pending for the next launch.
  public mutating func activationFinished(active: Bool) -> Command? {
    activationInFlight = false
    if !active { latched = true }
    awaitingApproval = false
    guard active, mayAutoSave else { return nil }
    mayAutoSave = false
    installPending = false
    defer { permitClicked = false }
    return permitClicked ? .saveFilter : .saveFilterIfNone
  }

  /// The activation request failed; the person decides whether to try again.
  public mutating func activationFailed() {
    activationInFlight = false
    latched = true
    abandon()
  }

  /// The person removed the filter or the extension: nothing is saved by itself after that.
  public mutating func abandon() {
    installPending = false
    mayAutoSave = false
    permitClicked = false
    saveDenied = false
  }

  /// The save failed because macOS was told not to allow filtering. The install is not saved
  /// again by itself; Try again is the person's to click.
  public mutating func denied() {
    saveDenied = true
  }

  /// The person clicked Try again: one save, and only after a refusal.
  public mutating func tryAgainClicked() -> Command? {
    guard saveDenied else { return nil }
    saveDenied = false
    return .saveFilter
  }

  /// Whether the app should look the extension up now and then, because nothing else would tell
  /// it about an approval: it waits for one and the system cannot report it.
  public func needsPolling(canObserve: Bool) -> Bool {
    awaitingApproval && !canObserve
  }

  private mutating func requestActivation() -> Command? {
    guard canActivate, !activationInFlight, !latched else { return nil }
    activationInFlight = true
    return .activate
  }
}
