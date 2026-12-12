/// What the window leads with: one sentence of state, the one action the person should take next,
/// and which step each error belongs under.
extension SetupProgress {
  /// The one action the window offers as its primary button.
  public enum NextAction: Equatable, Sendable {
    case showInFinder
    case install
    case openSettings
    case tryAgain
    case keepFilter

    public var title: String {
      switch self {
      case .showInFinder: "Show in Finder"
      case .install: "Install Filter"
      case .openSettings: "Open Login Items & Extensions"
      case .tryAgain: "Try Again"
      case .keepFilter: "Keep Filter"
      }
    }
  }

  /// The state in plain words, for the line under the app's name; a state that needs the person
  /// ends in what to do.
  public var headline: String {
    if update == .restartNeeded { return "Restart the Mac to finish updating the filter." }
    if case .updating = update { return "Updating the filter…" }
    switch filter {
    case .on:
      if case .counting = confirmation { return "The filter is on and waits to be kept." }
      if confirmation == .removing { return "The filter is being removed." }
      return "The filter is on."
    case .off:
      return "The filter is installed but turned off. Install Filter turns it on."
    case .notInstalled, .unknown:
      if awaitsApproval { return "Waiting for your approval in System Settings." }
      if save == .saving || extensionState == .requested { return "Setting up the filter…" }
      return filter == .unknown
        ? "Checking the filter…" : "The filter is off. Install Filter starts it."
    }
  }

  /// The next thing the person should do, or nil when nothing waits on them. `canActivate` is
  /// false outside /Applications (`AppLocation`); `uninstalling` while an uninstall runs.
  public func nextAction(canActivate: Bool, uninstalling: Bool) -> NextAction? {
    guard canActivate else { return .showInFinder }
    if uninstalling { return nil }
    if case .counting = confirmation { return .keepFilter }
    if offersTryAgain { return .tryAgain }
    if awaitsApproval { return .openSettings }
    let updating = if case .updating = update { true } else { false }
    if save == .saving || extensionState == .requested || updating { return nil }
    switch filter {
    case .notInstalled, .off: return .install
    case .on, .unknown: return nil
    }
  }

  /// The index in `steps` that an error of `step` is shown under.
  public static func stepIndex(for step: StepErrors.Step) -> Int {
    switch step {
    case .activateExtension, .deactivateExtension, .lookUpExtension: 0
    case .enableFilter, .removeFilter, .readFilter: 2
    }
  }
}
