import AppKit
import AppLogic
import Foundation
import NetworkExtension
import Observation
import ServiceManagement

/// Installs, confirms and removes the development filter, and keeps the status line current.
///
/// It talks to the system's extension manager and filter configuration, and makes one kind of
/// network call of its own: the network check around each save (`NetworkCheck`, `NetworkProbe`),
/// a HEAD request to each of three well-known HTTPS addresses before the save and again after it.
@MainActor
@Observable
final class FilterController {
  private(set) var extensionState = SetupProgress.Extension.unknown
  private(set) var filterState = SetupProgress.Filter.unknown
  private(set) var saveState = SetupProgress.Save.none
  private(set) var update = SetupProgress.Update.none
  private(set) var olderCopyWaiting = false
  /// The network check around the last save, for the window.
  private(set) var networkCheck = NetworkCheck.Phase.idle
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
      confirmation: confirmation, update: update, failed: Set(errors.entries.map(\.step)),
      olderCopyWaiting: olderCopyWaiting)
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
  /// Counts Remove filter and Uninstall clicks, so a save that waited for its network baseline
  /// is dropped when one came meanwhile.
  @ObservationIgnored private var removalsAsked = 0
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

  /// The app became active: the extension is looked up again, which updates it when the app
  /// bundles a newer one.
  func becameActive() {
    lookUp()
  }

  /// The version of the extension inside this app, from its own Info.plist.
  private static func bundledExtensionVersion() -> ExtensionVersion? {
    let folder = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions")
    let bundles =
      (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil))?
      .filter { $0.pathExtension == "systemextension" } ?? []
    guard bundles.count == 1, let info = Bundle(url: bundles[0])?.infoDictionary,
      let short = info["CFBundleShortVersionString"] as? String,
      let build = info["CFBundleVersion"] as? String
    else { return nil }
    return ExtensionVersion(short: short, build: build)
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
      lastResult = "Filter kept. Use Remove Filter in the Actions menu to turn it off."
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
    removalsAsked += 1
    flow.abandon()
    run(nil)
    Task { await remove() }
  }

  /// Where the Network Extensions switch is, if System Settings still answers to it. Undocumented:
  /// `x-apple.systempreferences` is the scheme System Settings registers and
  /// `com.apple.ExtensionsPreferences` the Login Items & Extensions pane, but the query naming the
  /// network extension point was found by research, not in Apple's documentation, and may stop
  /// working in any macOS release.
  private static let networkExtensionsSettingsURL =
    "x-apple.systempreferences:com.apple.ExtensionsPreferences"
    + "?extensionPointIdentifier=com.apple.system_extension.network_extension.extension-point"

  /// Opens System Settings at the Network Extensions switch with the undocumented URL above, and
  /// at Login Items & Extensions with the one documented call that does,
  /// `SMAppService.openSystemSettingsLoginItems()`, when that fails. The app cannot tell where
  /// Settings landed, so the written directions stay on screen either way.
  func openApprovalSettings() {
    if let url = URL(string: Self.networkExtensionsSettingsURL), NSWorkspace.shared.open(url) {
      return
    }
    SMAppService.openSystemSettingsLoginItems()
  }

  /// Removes the filter, then the system extension (`UninstallFlow`); the person confirmed it.
  func uninstall() {
    guard let command = uninstalling.start() else { return }
    removalsAsked += 1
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
    case .saveFilterIfNone:
      Task { await enableFilter(unlessSaved: true) }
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
      olderCopyWaiting = SetupProgress.olderCopyWaiting(in: found)
      errors.succeeded(.lookUpExtension)
      let command = flow.found(
        awaitingApproval: found.contains(where: \.isAwaitingUserApproval),
        uninstalling: extensionState == .uninstalling)
      // An older extension than the bundled one is replaced by itself; no approval is asked for
      // a replacement by the same team, and if macOS asks, the Setup steps show it.
      run(
        command
          ?? flow.updateFound(
            bundled: Self.bundledExtensionVersion(), running: extensionState, update: update,
            uninstalling: uninstalling.isRunning))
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

  /// Saves and enables the filter. `unlessSaved`, for a save no click asked for, leaves a filter
  /// configuration that exists, or one that cannot be read, as it is.
  private func enableFilter(unlessSaved: Bool = false) async {
    guard !saving else {
      lastResult =
        "Still waiting for macOS to save the filter. If it asks whether Tiny Bouncer may filter"
        + " network content, click Allow."
      return
    }
    saving = true
    if unlessSaved, await filterExists() != false {
      saving = false
      lastResult = "A filter was already installed; it was left as it is."
      refreshFilterState()
      return
    }
    saveState = .saving
    // Taken before the save, so a network that was down already is not blamed on the filter.
    networkCheck = .baseline
    let removals = removalsAsked
    let baseline = await NetworkProbe.run()
    networkCheck = .idle
    // Remove filter or Uninstall clicked while the baseline ran: the save is no longer wanted.
    guard removalsAsked == removals else {
      saving = false
      saveState = .none
      return
    }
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
      let save = savesSucceeded
      Task { await checkNetwork(baseline: baseline, afterSave: save) }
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

  /// Probes in rounds after save number `save` (`NetworkCheck`): keeps the filter once a round
  /// shows the network works through it, removes it at once when every round shows it does not,
  /// and otherwise, or when the countdown has moved on, leaves the decision to the countdown and
  /// the person. The countdown runs throughout, so the saved flag that undoes an unkept filter
  /// at the next launch stays armed, and quitting during the check removes the filter.
  private func checkNetwork(baseline: [NetworkCheck.Outcome], afterSave save: Int) async {
    var rounds: [NetworkCheck.Round] = []
    while true {
      networkCheck = .checking(round: rounds.count + 1)
      try? await Task.sleep(for: NetworkCheck.roundDelay)
      // The extension's count of flows seen, around the probes: the evidence that the filter was
      // in their path.
      let seenBefore = try? await FlowLogClient.fetch().get().counters.flowsSeen
      let outcomes = await NetworkProbe.run()
      let seenAfter = try? await FlowLogClient.fetch().get().counters.flowsSeen
      // A newer save checks for itself; a filter kept or removed meanwhile needs no answer.
      guard save == savesSucceeded, case .counting = countdown.phase else {
        if save == savesSucceeded { networkCheck = .idle }
        return
      }
      rounds.append(
        NetworkCheck.Round(
          outcomes, filterSaw: NetworkCheck.filterSaw(before: seenBefore, after: seenAfter)))
      let verdict = NetworkCheck.decide(
        baseline: baseline, rounds: rounds, secondsLeft: countdown.secondsLeft(at: clock.now))
      if verdict == .probeAgain { continue }
      networkCheck = .decided(verdict)
      switch verdict {
      case .keep:
        keep()
      case .remove:
        if countdown.networkBroken() == .removeFilter {
          countdownChanged()
          await remove()
        }
      case .fallBack, .probeAgain:
        break
      }
      return
    }
  }

  /// Whether a filter configuration exists, or nil when it cannot be read.
  private func filterExists() async -> Bool? {
    let manager = NEFilterManager.shared()
    do {
      try await manager.loadFromPreferences()
      return manager.providerConfiguration != nil
    } catch {
      return nil
    }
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

/// The requests of the network check (`NetworkCheck`): one HEAD request to each of its probes, all
/// at once, each given up after `NetworkCheck.timeout`. Any HTTP answer counts as reached; a
/// failure counts as unreached only when it means no connection (`NetworkCheck.Outcome`).
/// Redirects are not followed, and no cookies, cache or credentials are kept or sent: an
/// ephemeral session, thrown away after each run.
enum NetworkProbe {
  /// The outcomes in the order of `NetworkCheck.probes`.
  nonisolated static func run() async -> [NetworkCheck.Outcome] {
    let seconds = TimeInterval(NetworkCheck.timeout.components.seconds)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = seconds
    configuration.timeoutIntervalForResource = seconds
    configuration.waitsForConnectivity = false
    configuration.httpCookieAcceptPolicy = .never
    configuration.httpShouldSetCookies = false
    configuration.urlCache = nil
    configuration.urlCredentialStorage = nil
    let session = URLSession(configuration: configuration)
    defer { session.invalidateAndCancel() }
    return await withTaskGroup(of: (Int, NetworkCheck.Outcome).self) { group in
      for (index, address) in NetworkCheck.probes.enumerated() {
        group.addTask { (index, await probe(address, seconds: seconds, session: session)) }
      }
      var outcomes = Array(
        repeating: NetworkCheck.Outcome.unreached, count: NetworkCheck.probes.count)
      for await (index, outcome) in group {
        outcomes[index] = outcome
      }
      return outcomes
    }
  }

  private nonisolated static func probe(
    _ address: String, seconds: TimeInterval, session: URLSession
  ) async -> NetworkCheck.Outcome {
    guard let url = URL(string: address) else { return .inconclusive }
    var request = URLRequest(
      url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: seconds)
    request.httpMethod = "HEAD"
    request.httpShouldHandleCookies = false
    do {
      let (_, response) = try await session.data(for: request, delegate: RefuseRedirects())
      return response is HTTPURLResponse ? .reached : .inconclusive
    } catch let error as URLError {
      return NetworkCheck.Outcome(urlErrorCode: error.errorCode)
    } catch {
      return .inconclusive
    }
  }
}

/// Answers every redirect with "do not follow", so the redirect itself is the answer.
private final class RefuseRedirects: NSObject, URLSessionTaskDelegate, Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest
  ) async -> URLRequest? {
    nil
  }
}
