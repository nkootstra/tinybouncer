import AppLogic
import Testing

/// What happens to the flow, in the words of the app's shell.
enum FlowEvent: Equatable, Sendable, CaseIterable {
  case click
  case foundAwaiting
  case foundNotAwaiting
  case foundUninstalling
  case needsApproval
  case becameEnabled
  case finished
  case finishedAfterRestart
  case failed
  case abandon

  /// Every event that is not a click.
  static let clickFree = allCases.filter { $0 != .click }
}

/// The commands `events` give from a launch with `pending` saved.
private func commands(
  pending: Bool, removing: Bool = false, _ events: [FlowEvent]
) -> [InstallFlow.Command] {
  var flow = InstallFlow(installPendingFromLastRun: pending, removingUnconfirmedFilter: removing)
  return events.compactMap { flow.apply($0) }
}

extension InstallFlow {
  mutating func apply(_ event: FlowEvent) -> Command? {
    switch event {
    case .click: return installClicked()
    case .foundAwaiting: return found(awaitingApproval: true, uninstalling: false)
    case .foundNotAwaiting: return found(awaitingApproval: false, uninstalling: false)
    case .foundUninstalling: return found(awaitingApproval: false, uninstalling: true)
    case .needsApproval:
      needsApproval()
      return nil
    case .becameEnabled: return becameEnabled()
    case .finished: return activationFinished(active: true)
    case .finishedAfterRestart: return activationFinished(active: false)
    case .failed:
      activationFailed()
      return nil
    case .abandon:
      abandon()
      return nil
    }
  }
}

private let scenarios: [(pending: Bool, removing: Bool, [FlowEvent], [InstallFlow.Command])] = [
  // The first install: click, approve, save.
  (false, false, [.click, .needsApproval, .finished], [.activate, .saveFilter]),
  // A second click while the first request waits asks nothing new.
  (false, false, [.click, .needsApproval, .click, .finished], [.activate, .saveFilter]),
  // Quit while waiting for approval; the next launch asks again and saves once approved.
  (true, false, [.foundAwaiting, .finished], [.activate, .saveFilterIfNone]),
  // Waiting for approval from a run that saved nothing about it.
  (false, false, [.foundAwaiting, .finished], [.activate, .saveFilterIfNone]),
  // Approved while the app was closed, quit before the save: asked again, saved once.
  (true, false, [.foundNotAwaiting, .finished], [.activate, .saveFilterIfNone]),
  // Nothing started: a launch asks for nothing.
  (false, false, [.foundNotAwaiting, .becameEnabled, .finished], []),
  // The last run's filter was not kept: its install is over.
  (true, true, [.foundNotAwaiting, .finished], []),
  // Two requests finishing save once.
  (false, false, [.click, .finished, .finished], [.activate, .saveFilter]),
  // The system reports the approval while the request is in flight: it finishes by itself.
  (false, false, [.click, .needsApproval, .becameEnabled, .finished], [.activate, .saveFilter]),
  // Approved with no request in flight: asked again.
  (false, false, [.click, .failed, .click, .needsApproval], [.activate, .activate]),
  // Completes after a restart: nothing saved now, the next launch finishes it, leaving a filter
  // that exists (an upgrade of a kept one) alone.
  (false, false, [.click, .finishedAfterRestart], [.activate]),
  (true, false, [.foundNotAwaiting, .finished], [.activate, .saveFilterIfNone]),
  // A click, then an approval found later in the same run: the click's save stays unconditional.
  (false, false, [.click, .foundAwaiting, .finished], [.activate, .saveFilter]),
  // A failed request ends the install.
  (false, false, [.click, .failed, .becameEnabled, .foundNotAwaiting], [.activate]),
  // The look-up after a failure still finds the approval waiting: no new request by itself.
  (false, false, [.click, .needsApproval, .failed, .foundAwaiting, .foundAwaiting], [.activate]),
  // Waiting for a restart: the same run asks nothing more.
  (false, false, [.click, .finishedAfterRestart, .foundNotAwaiting, .becameEnabled], [.activate]),
  // A click lifts the latch.
  (false, false, [.click, .failed, .click, .finished], [.activate, .activate, .saveFilter]),
  // Removing the filter or the extension takes the permit back.
  (false, false, [.click, .needsApproval, .abandon, .finished], [.activate]),
  (false, false, [.click, .foundUninstalling, .finished], [.activate]),
]

@Test(arguments: scenarios)
func eachScenarioGivesItsCommands(
  pending: Bool, removing: Bool, events: [FlowEvent], expected: [InstallFlow.Command]
) {
  #expect(commands(pending: pending, removing: removing, events) == expected)
}

/// Every sequence of up to five events without a click, from either kind of launch.
private func clickFreeSequences() -> [[FlowEvent]] {
  var all: [[FlowEvent]] = [[]]
  var last: [[FlowEvent]] = [[]]
  for _ in 0..<5 {
    last = last.flatMap { sequence in FlowEvent.clickFree.map { sequence + [$0] } }
    all += last
  }
  return all
}

/// Without a click, each save needs its own approval found waiting (or the install the last run
/// left pending, for the first), and a second activation request needs the first to have
/// finished or failed.
@Test(arguments: [false, true])
func withoutAClickNothingRepeatsWithoutANewApproval(pending: Bool) {
  for events in clickFreeSequences() {
    var flow = InstallFlow(installPendingFromLastRun: pending)
    var mayStillSave = pending
    var answeredSinceActivation = true
    for event in events {
      if event == .foundAwaiting { mayStillSave = true }
      switch flow.apply(event) {
      case .saveFilter:
        // Only a click may save over an existing filter.
        Issue.record("an unconditional save without a click: \(events)")
      case .saveFilterIfNone:
        #expect(mayStillSave, "\(events)")
        mayStillSave = false
      case .activate:
        #expect(answeredSinceActivation, "\(events)")
        answeredSinceActivation = false
      case nil:
        break
      }
      if [.finished, .finishedAfterRestart, .failed].contains(event) {
        answeredSinceActivation = true
      }
    }
    // After a failure, or a finish that waits for a restart, nothing is asked for again.
    if let latch = events.firstIndex(where: { $0 == .failed || $0 == .finishedAfterRestart }) {
      var replay = InstallFlow(installPendingFromLastRun: pending)
      for event in events[...latch] { _ = replay.apply(event) }
      for event in events[(latch + 1)...] {
        #expect(replay.apply(event) != .activate, "\(events)")
      }
    }
  }
}

/// Asking for the save ends the install, so a quit while macOS asks does not save again at the
/// next launch.
@Test func theSaveClearsThePendingInstallAtOnce() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  _ = flow.installClicked()
  #expect(flow.installPending)
  #expect(flow.activationFinished(active: true) == .saveFilter)
  #expect(!flow.installPending)
  #expect(!flow.mayAutoSave)
}

@Test(arguments: [(true, false, true), (true, true, false), (false, false, false)])
func pollingOnlyWhileWaitingAndUnobserved(awaiting: Bool, canObserve: Bool, polls: Bool) {
  var flow = InstallFlow(installPendingFromLastRun: false)
  _ = flow.found(awaitingApproval: awaiting, uninstalling: false)
  #expect(flow.needsPolling(canObserve: canObserve) == polls)
}

@Test func anApprovalStopsThePolling() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  _ = flow.installClicked()
  flow.needsApproval()
  #expect(flow.needsPolling(canObserve: false))
  _ = flow.becameEnabled()
  #expect(!flow.needsPolling(canObserve: false))
}

/// Try again saves once per refusal, and only after one.
@Test func tryAgainSavesOncePerRefusal() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  #expect(flow.tryAgainClicked() == nil)
  _ = flow.installClicked()
  #expect(flow.activationFinished(active: true) == .saveFilter)
  flow.denied()
  #expect(flow.tryAgainClicked() == .saveFilter)
  #expect(flow.tryAgainClicked() == nil)
  flow.denied()
  flow.abandon()
  #expect(flow.tryAgainClicked() == nil)
}

/// A refusal is not saved again by itself, also when the activation finishes once more.
@Test func aRefusalIsNotRetriedWithoutAClick() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  _ = flow.installClicked()
  _ = flow.activationFinished(active: true)
  flow.denied()
  #expect(flow.activationFinished(active: true) == nil)
  #expect(flow.becameEnabled() == nil)
}
