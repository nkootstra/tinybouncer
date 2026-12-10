import AppKit
import AppLogic
import Foundation
import NetworkExtension
import Observation
import ServiceManagement

/// Installs, confirms and removes the development filter, and keeps the status line current.
///
/// No network calls of its own: it talks to the system's extension manager and filter
/// configuration only.
@MainActor
@Observable
final class FilterController {
  private(set) var extensionState = SetupProgress.Extension.unknown
  private(set) var filterState = SetupProgress.Filter.unknown
  private(set) var saveState = SetupProgress.Save.none
  private(set) var update = SetupProgress.Update.none
  private(set) var lastResult: String?
  /// The errors to show; a later success clears the ones it makes stale.
  private(set) var errors = StepErrors()
  /// Seconds left to click "Keep filter", or nil when no countdown runs.
  private(set) var secondsLeft: Int?
  /// Whether a filter may be on that nobody kept: counting down, or being removed.
  private(set) var awaitsConfirmation = false
  private(set) var confirmation = SetupProgress.Confirmation.none
  /// Uninstall Tiny Bouncer, and what to say about it.
  private(set) var uninstalling = UninstallFlow()
  /// Where the app runs from; outside /Applications macOS activates no system extension.
  let location = AppLocation(
    bundlePath: Bundle.main.bundleURL.resolvingSymlinksInPath().standardizedFileURL.path)

  /// The first-run steps for the window's list.
  var progress: SetupProgress {
    SetupProgress(
      extensionState: extensionState, filter: filterState, save: saveState,
      confirmation: confirmation, update: update, failed: Set(errors.entries.map(\.step)))
  }

  /// Whether the extension waits for the person to turn it on in System Settings.
  var awaitsApproval: Bool { extensionState == .awaitingApproval }

  @ObservationIgnored private var countdown = KeepFilterCountdown<ContinuousClock.Instant>()
  @ObservationIgnored private let clock = ContinuousClock()
  /// The requests not yet answered, by a number of their own: the system keeps only a weak
  /// reference to each delegate.
  @ObservationIgnored private var requests: [Int: SystemExtensionRequester] = [:]
  @ObservationIgnored private var lastRequestID = 0
  @ObservationIgnored private var ticker: Task<Void, Never>?
  @ObservationIgnored private var keepAwake: (any NSObjectProtocol)?
  @ObservationIgnored private var configurationObserver: (any NSObjectProtocol)?
  /// Whether a save is under way. Two activations finishing together, such as after Install
  /// filter was clicked twice while waiting for approval, save once; overlapping saves also
  /// reset the saved countdown flag while the first was still under way.
  @ObservationIgnored private var saving = false
  /// Counts the saves that succeeded, so a removal that started before one does not end the
  /// countdown that save started.
  @ObservationIgnored private var savesSucceeded = 0
  /// When to ask for activation and when to save by itself; see `InstallFlow`.
  @ObservationIgnored private var flow = InstallFlow(installPendingFromLastRun: false)
  /// Tells the app about an approval in System Settings on macOS 15.1 and later; nil before, or
  /// when the system refused the observer, and the app then looks the extension up every few
  /// seconds while it waits.
  @ObservationIgnored private var workspaceObserver: AnyObject?
  @ObservationIgnored private var poller: Task<Void, Never>?

  /// Saved while a filter may be in place unconfirmed, so a crash or forced quit during the
  /// countdown is undone at the next launch.
  private static let awaitingConfirmationKey = "AwaitingFilterConfirmation"
  /// Saved while an install was started and the filter not yet saved (`InstallFlow`).
  private static let installPendingKey = "InstallPending"

  func launched() {
    configurationObserver = NotificationCenter.default.addObserver(
      forName: .NEFilterConfigurationDidChange, object: nil, queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated { self?.refreshFilterState() }
    }
    if #available(macOS 15.1, *) {
      workspaceObserver = ExtensionWorkspaceObserver { [weak self] change in
        self?.workspaceChanged(change)
      }
    }
    let unconfirmed = UserDefaults.standard.bool(forKey: Self.awaitingConfirmationKey)
    let removing = countdown.launched(unconfirmedFromLastRun: unconfirmed) == .removeFilter
    flow = InstallFlow(
      installPendingFromLastRun: UserDefaults.standard.bool(forKey: Self.installPendingKey),
      removingUnconfirmedFilter: removing, canActivate: location.canActivate)
    run(nil)
    if removing {
      lastResult = "The filter was not kept last time; removing it."
      Task { await remove() }
    } else {
      refreshFilterState()
    }
    // What it finds decides whether an install that waited goes on.
    submit(.properties)
  }

  // MARK: Buttons

  func install() {
    run(flow.installClicked())
  }

  func keep() {
    if countdown.keep(at: clock.now) == .removeFilter {
      countdownChanged()
      Task { await remove() }
      return
    }
    countdownChanged()
    if countdown.phase == .kept {
      lastResult = "Filter kept. Use Remove filter to turn it off."
    }
  }

  /// Saves the filter once more after macOS was told not to allow filtering.
  func tryAgain() {
    run(flow.tryAgainClicked())
  }

  /// Shows the app in the Finder, to move it to /Applications.
  func showInFinder() {
    NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
  }

  func removeFilter() {
    flow.abandon()
    run(nil)
    Task { await remove() }
  }

  /// Opens System Settings at Login Items & Extensions with the one documented call that does,
  /// `SMAppService.openSystemSettingsLoginItems()`; it cannot open the Network Extensions sheet.
  func openApprovalSettings() {
    SMAppService.openSystemSettingsLoginItems()
  }

  /// Removes the filter, then the system extension (`UninstallFlow`); the person confirmed it.
  func uninstall() {
    guard let command = uninstalling.start() else { return }
    flow.abandon()
    run(nil)
    perform(command)
  }

  private func perform(_ command: UninstallFlow.Command?) {
    switch command {
    case .removeFilter:
      Task {
        if await remove() {
          perform(uninstalling.filterRemoved())
        } else {
          uninstalling.filterRemovalFailed()
        }
      }
    case .deactivateExtension:
      submit(.deactivate)
    case nil:
      break
    }
  }

  /// Whether quitting has to wait for the filter to be removed first; `done` then runs once,
  /// after the removal or after ten seconds, whichever comes first. A removal that did not finish
  /// is tried again at the next launch.
  func prepareToQuit(done: @escaping @MainActor () -> Void) -> Bool {
    guard countdown.appWillQuit() == .removeFilter else { return false }
    countdownChanged()
    var replied = false
    let finish = {
      guard !replied else { return }
      replied = true
      done()
    }
    Task {
      await remove()
      finish()
    }
    Task {
      try? await Task.sleep(for: .seconds(10))
      finish()
    }
    return true
  }

  // MARK: System extension requests

  /// Saves the flow's pending install and carries out its command, then starts or stops the
  /// polling to match it.
  private func run(_ command: InstallFlow.Command?) {
    UserDefaults.standard.set(flow.installPending, forKey: Self.installPendingKey)
    // The flow decides whether Try again still means anything; a refusal it let go of (after
    // Remove filter, Uninstall or Install filter) is not offered.
    if saveState == .denied && !flow.saveDenied { saveState = .none }
    switch command {
    case .activate:
      switch extensionState {
      case .enabled, .awaitingApproval: break
      default: extensionState = .requested
      }
      submit(.activate)
    case .saveFilter:
      Task { await enableFilter() }
    case nil:
      break
    }
    updatePolling()
  }

  private func workspaceChanged(_ change: ExtensionWorkspaceChange) {
    if change == .enabled { run(flow.becameEnabled()) }
    lookUp()
  }

  /// A look-up, unless one is under way.
  private func lookUp() {
    guard !requests.values.contains(where: { $0.kind == .properties }) else { return }
    submit(.properties)
  }

  private func updatePolling() {
    guard flow.needsPolling(canObserve: workspaceObserver != nil) else {
      poller?.cancel()
      poller = nil
      return
    }
    guard poller == nil else { return }
    poller = Task { [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(3))
        guard !Task.isCancelled else { return }
        self?.lookUp()
      }
    }
  }

  private func submit(_ kind: SystemExtensionRequester.Kind) {
    lastRequestID += 1
    let id = lastRequestID
    requests[id] = SystemExtensionRequester(kind) { [weak self] kind, event in
      self?.handle(event, of: kind, id: id)
    }
  }

  private func handle(
    _ event: SystemExtensionRequester.Event, of kind: SystemExtensionRequester.Kind, id: Int
  ) {
    switch event {
    case .needsUserApproval:
      extensionState = .awaitingApproval
      flow.needsApproval()
      run(nil)
    case .replacing(let old, let new):
      update = .updating(from: old, to: new)
    case .found(let found):
      requests[id] = nil
      extensionState = SetupProgress.Extension(found: found)
      errors.succeeded(.lookUpExtension)
      run(
        flow.found(
          awaitingApproval: found.contains(where: \.isAwaitingUserApproval),
          uninstalling: extensionState == .uninstalling))
    case .finished(let afterReboot):
      requests[id] = nil
      finished(kind, completesAfterReboot: afterReboot)
    case .failed(let domain, let code, let message):
      requests[id] = nil
      let failure = ExtensionRequestFailure(domain: domain, code: code, description: message)
      switch kind {
      case .activate:
        update = update.failed()
        flow.activationFailed()
        run(nil)
      case .deactivate:
        uninstalling.deactivationFailed(failure)
        // Deactivating an extension the system does not know leaves nothing to report.
        if failure == .notFound {
          extensionState = .notInstalled
          errors.succeeded(.deactivateExtension)
          return
        }
      case .properties:
        break
      }
      errors.failed(
        Self.step(kind),
        failure == .unsupportedLocation
          ? AppLocation.elsewhereSentence
          : StatusText.capped(
            "The request to \(Self.verb(kind)) the extension failed: \(message)"))
      if kind != .properties { submit(.properties) }
    }
  }

  private func finished(_ kind: SystemExtensionRequester.Kind, completesAfterReboot: Bool) {
    errors.succeeded(Self.step(kind))
    switch kind {
    case .properties:
      return
    case .activate where completesAfterReboot:
      // A replacement that waits for a restart leaves the old version running.
      if update == .none { extensionState = .activatedAfterRestart }
      update = update.finished(afterRestart: true)
      run(flow.activationFinished(active: false))
    case .activate:
      if case .updating = update { lastResult = "Filter updated." }
      update = update.finished(afterRestart: false)
      // The look-up that follows gives the version.
      extensionState = .enabled(version: nil)
      lookUp()
      run(flow.activationFinished(active: true))
    case .deactivate where completesAfterReboot:
      extensionState = .deactivatedAfterRestart
      uninstalling.extensionDeactivated(afterRestart: true)
    case .deactivate:
      extensionState = .notInstalled
      uninstalling.extensionDeactivated(afterRestart: false)
    }
  }

  private static func step(_ kind: SystemExtensionRequester.Kind) -> StepErrors.Step {
    switch kind {
    case .activate: .activateExtension
    case .deactivate: .deactivateExtension
    case .properties: .lookUpExtension
    }
  }

  private static func verb(_ kind: SystemExtensionRequester.Kind) -> String {
    switch kind {
    case .activate: "activate"
    case .deactivate: "deactivate"
    case .properties: "look up"
    }
  }

  // MARK: Filter configuration

  private func enableFilter() async {
    guard !saving else {
      lastResult =
        "Still waiting for macOS to save the filter. If it asks whether Tiny Bouncer may filter"
        + " network content, click Allow."
      return
    }
    saving = true
    saveState = .saving
    let manager = NEFilterManager.shared()
    // Armed before saving, so a crash between saving and starting the countdown is undone too.
    UserDefaults.standard.set(true, forKey: Self.awaitingConfirmationKey)
    do {
      try await manager.loadFromPreferences()
      let configuration = NEFilterProviderConfiguration()
      configuration.filterSockets = true
      configuration.filterPackets = false
      configuration.filterDataProviderBundleIdentifier =
        SystemExtensionRequester.extensionIdentifier
      manager.providerConfiguration = configuration
      manager.localizedDescription = "Tiny Bouncer (development)"
      manager.isEnabled = true
      try await manager.saveToPreferences()
      saving = false
      saveState = .none
      countdown.filterSaved(at: clock.now)
      savesSucceeded += 1
      countdownChanged()
      lastResult = "Filter installed and enabled."
      errors.succeeded(.enableFilter)
    } catch {
      saving = false
      saveState = .none
      countdownChanged()
      let error = error as NSError
      let failure = FilterSaveFailure(
        domain: error.domain, code: error.code, description: error.localizedDescription)
      if failure == .permissionDenied {
        saveState = .denied
        flow.denied()
      } else {
        errors.failed(.enableFilter, failure.sentence)
      }
    }
    refreshFilterState()
  }

  /// Removes the filter configuration; works whatever the state of the extension.
  /// Returns whether the configuration is gone.
  @discardableResult
  private func remove() async -> Bool {
    let manager = NEFilterManager.shared()
    let savesBefore = savesSucceeded
    do {
      try await manager.loadFromPreferences()
      if manager.providerConfiguration == nil {
        lastResult = "No filter was installed."
      } else {
        try await manager.removeFromPreferences()
        lastResult = "Filter removed."
      }
      if savesSucceeded == savesBefore {
        countdown.filterRemoved()
        countdownChanged()
      }
      errors.succeeded(.removeFilter)
      refreshFilterState()
      return true
    } catch {
      countdown.removalFailed(at: clock.now)
      countdownChanged()
      errors.failed(
        .removeFilter,
        StatusText.capped("Could not remove the filter: \(error.localizedDescription)"))
    }
    refreshFilterState()
    return false
  }

  private func refreshFilterState() {
    Task {
      let manager = NEFilterManager.shared()
      do {
        try await manager.loadFromPreferences()
        filterState =
          manager.providerConfiguration == nil
          ? .notInstalled : manager.isEnabled ? .on : .off
        errors.succeeded(.readFilter)
      } catch {
        filterState = .unknown
        errors.failed(
          .readFilter,
          StatusText.capped(
            "Could not read the filter configuration: \(error.localizedDescription)"))
      }
    }
  }

  // MARK: Countdown

  /// Saves the countdown's state and starts or stops the ticker to match it.
  private func countdownChanged() {
    // A save under way armed the flag itself; it stays armed until the save is decided.
    UserDefaults.standard.set(
      countdown.awaitsConfirmation || saving, forKey: Self.awaitingConfirmationKey)
    secondsLeft = countdown.secondsLeft(at: clock.now)
    awaitsConfirmation = countdown.awaitsConfirmation
    confirmation = Self.confirmation(countdown, secondsLeft: secondsLeft)
    guard countdown.needsTicks else {
      ticker?.cancel()
      ticker = nil
      if let keepAwake { ProcessInfo.processInfo.endActivity(keepAwake) }
      keepAwake = nil
      return
    }
    guard ticker == nil else { return }
    // App Nap would slow the ticker while the window is hidden.
    keepAwake = ProcessInfo.processInfo.beginActivity(
      options: .userInitiated, reason: "Removing the filter unless it is kept")
    ticker = Task { [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(for: .milliseconds(250))
        self?.tick()
      }
    }
  }

  private func tick() {
    let retrying = if case .removalFailed = countdown.phase { true } else { false }
    if countdown.tick(at: clock.now) == .removeFilter {
      lastResult =
        retrying ? "Trying again to remove the filter." : "Filter not kept in time; removing it."
      countdownChanged()
      Task { await remove() }
    } else {
      secondsLeft = countdown.secondsLeft(at: clock.now)
      confirmation = Self.confirmation(countdown, secondsLeft: secondsLeft)
    }
  }

  private static func confirmation(
    _ countdown: KeepFilterCountdown<ContinuousClock.Instant>, secondsLeft: Int?
  ) -> SetupProgress.Confirmation {
    switch countdown.phase {
    case .idle: .none
    case .counting: .counting(secondsLeft: secondsLeft ?? 0)
    case .kept: .kept
    case .removing, .removalFailed: .removing
    }
  }
}
