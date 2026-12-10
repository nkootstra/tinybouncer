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
  private(set) var extensionState = "Unknown"
  private(set) var filterState = "Unknown"
  /// Whether the extension waits for the person to turn it on in System Settings.
  private(set) var awaitsApproval = false
  private(set) var lastResult: String?
  /// The errors to show; a later success clears the ones it makes stale.
  private(set) var errors = StepErrors()
  /// Seconds left to click "Keep filter", or nil when no countdown runs.
  private(set) var secondsLeft: Int?
  /// Whether a filter may be on that nobody kept: counting down, or being removed.
  private(set) var awaitsConfirmation = false

  @ObservationIgnored private var countdown = KeepFilterCountdown<ContinuousClock.Instant>()
  @ObservationIgnored private let clock = ContinuousClock()
  @ObservationIgnored private var requests: [SystemExtensionRequester] = []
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

  /// Saved while a filter may be in place unconfirmed, so a crash or forced quit during the
  /// countdown is undone at the next launch.
  private static let awaitingConfirmationKey = "AwaitingFilterConfirmation"

  func launched() {
    configurationObserver = NotificationCenter.default.addObserver(
      forName: .NEFilterConfigurationDidChange, object: nil, queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated { self?.refreshFilterState() }
    }
    let unconfirmed = UserDefaults.standard.bool(forKey: Self.awaitingConfirmationKey)
    if countdown.launched(unconfirmedFromLastRun: unconfirmed) == .removeFilter {
      lastResult = "The filter was not kept last time; removing it."
      Task { await remove() }
    } else {
      refreshFilterState()
    }
    submit(.properties)
  }

  // MARK: Buttons

  func install() {
    lastResult = "Asked the system to activate the extension."
    submit(.activate)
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

  func removeFilter() {
    Task { await remove() }
  }

  /// Opens System Settings at Login Items & Extensions with the one documented call that does,
  /// `SMAppService.openSystemSettingsLoginItems()`; it cannot open the Network Extensions sheet.
  func openApprovalSettings() {
    SMAppService.openSystemSettingsLoginItems()
  }

  func uninstall() {
    lastResult = "Asked the system to deactivate the extension."
    submit(.deactivate)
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

  private func submit(_ kind: SystemExtensionRequester.Kind) {
    let requester = SystemExtensionRequester(kind) { [weak self] kind, event in
      self?.handle(event, of: kind)
    }
    requests.append(requester)
  }

  private func handle(
    _ event: SystemExtensionRequester.Event, of kind: SystemExtensionRequester.Kind
  ) {
    switch event {
    case .needsUserApproval:
      extensionState = Self.awaitingApproval
      awaitsApproval = true
    case .replacing(let old, let new):
      lastResult = StatusText.capped("Replacing extension \(old) with \(new).")
    case .found(let found):
      extensionState = Self.describe(found)
      awaitsApproval = extensionState == Self.awaitingApproval
      errors.succeeded(.lookUpExtension)
    case .finished(let afterReboot):
      finished(kind, completesAfterReboot: afterReboot)
    case .failed(let message):
      finishedRequest(kind)
      errors.failed(
        Self.step(kind),
        StatusText.capped("The request to \(Self.verb(kind)) the extension failed: \(message)"))
      if kind != .properties { submit(.properties) }
    }
  }

  private func finished(_ kind: SystemExtensionRequester.Kind, completesAfterReboot: Bool) {
    finishedRequest(kind)
    errors.succeeded(Self.step(kind))
    if kind != .properties { awaitsApproval = false }
    switch kind {
    case .properties:
      return
    case .activate where completesAfterReboot:
      extensionState = "Activated after the next restart"
    case .activate:
      extensionState = "Activated"
      Task { await enableFilter() }
    case .deactivate where completesAfterReboot:
      extensionState = "Deactivated after the next restart"
      lastResult = "The extension will be removed after the next restart."
    case .deactivate:
      extensionState = "Not installed"
      lastResult = "Extension deactivated."
    }
  }

  private func finishedRequest(_ kind: SystemExtensionRequester.Kind) {
    if let index = requests.firstIndex(where: { $0.kind == kind }) {
      requests.remove(at: index)
    }
  }

  private static func describe(_ found: [SystemExtensionRequester.Found]) -> String {
    if let active = found.first(where: \.isEnabled) {
      return StatusText.capped("Activated, version \(active.version)")
    }
    if found.contains(where: \.isAwaitingUserApproval) {
      return awaitingApproval
    }
    if found.contains(where: \.isUninstalling) {
      return "Being uninstalled"
    }
    return found.isEmpty ? "Not installed" : "Installed, not enabled"
  }

  /// Where macOS 27 puts the switch: not in the list at the top of the page, but in the sheet
  /// behind the info button next to Network Extensions, under Extensions at the bottom.
  static let awaitingApproval =
    "Waiting for your approval. In System Settings > General > Login Items & Extensions, scroll"
    + " to Extensions at the bottom, click the info button next to Network Extensions and turn on"
    + " Tiny Bouncer."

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
      countdown.filterSaved(at: clock.now)
      savesSucceeded += 1
      countdownChanged()
      lastResult = "Filter installed and enabled."
      errors.succeeded(.enableFilter)
    } catch {
      saving = false
      countdownChanged()
      let error = error as NSError
      let failure = FilterSaveFailure(
        domain: error.domain, code: error.code, description: error.localizedDescription)
      if failure == .permissionDenied {
        lastResult = failure.sentence
      } else {
        errors.failed(.enableFilter, failure.sentence)
      }
    }
    refreshFilterState()
  }

  /// Removes the filter configuration; works whatever the state of the extension.
  private func remove() async {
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
    } catch {
      countdown.removalFailed(at: clock.now)
      countdownChanged()
      errors.failed(
        .removeFilter,
        StatusText.capped("Could not remove the filter: \(error.localizedDescription)"))
    }
    refreshFilterState()
  }

  private func refreshFilterState() {
    Task {
      let manager = NEFilterManager.shared()
      do {
        try await manager.loadFromPreferences()
        filterState =
          manager.providerConfiguration == nil
          ? "Not installed" : manager.isEnabled ? "On" : "Off"
        errors.succeeded(.readFilter)
      } catch {
        filterState = "Unknown"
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
    }
  }
}
