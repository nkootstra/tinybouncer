import AppLogic
import Testing

// Nothing here connects: the retry is pure, and the app's shell does the waiting and the calls.

/// The waits after each failed check in a row while the extension is believed to serve: doubling
/// from one second, capped.
@Test func waitsDoubleUpToTheCap() {
  var retry = ConnectionRetry()
  var waits: [Duration] = []
  for _ in 0..<8 {
    retry.checked(.notReached)
    waits.append(retry.wait(after: .notReached, extensionServes: true, windowVisible: true)!)
  }
  #expect(waits == [1, 2, 4, 8, 16, 30, 30, 30].map { .seconds($0) })
}

/// No wait, so no further check, unless no connection was made, the extension is believed to
/// serve and the window is visible.
@Test(arguments: [
  (ConnectionState.notReached, true, true, true),
  (.notReached, false, true, false),
  (.notReached, true, false, false),
  (.connected, true, true, false),
  (.checking, true, true, false),
  (.notThisBuild, true, true, false),
  (.refused, true, true, false),
  (.otherRelease, true, true, false),
])
func retriesOnlyWhileTheExtensionShouldAnswer(
  state: ConnectionState, serves: Bool, visible: Bool, retries: Bool
) {
  var retry = ConnectionRetry()
  retry.checked(state)
  #expect(
    (retry.wait(after: state, extensionServes: serves, windowVisible: visible) != nil) == retries)
}

/// It gives up after five failures in a row; an answer or a restart starts the count again.
@Test func givesUpAfterFiveFailuresAndStartsOver() {
  var retry = ConnectionRetry()
  for _ in 0..<4 { retry.checked(.notReached) }
  #expect(!retry.hasGivenUp)
  retry.checked(.notReached)
  #expect(retry.hasGivenUp)
  #expect(
    retry.wait(after: .notReached, extensionServes: true, windowVisible: true) == .seconds(16))
  retry.restart()
  #expect(!retry.hasGivenUp)
  #expect(retry.wait(after: .notReached, extensionServes: true, windowVisible: true) == .seconds(1))
  for _ in 0..<5 { retry.checked(.notReached) }
  retry.checked(.connected)
  #expect(retry.failures == 0)
}

private let on = SetupProgress(extensionState: .enabled(version: "0.1.0 (3)"), filter: .on)

@Test(arguments: [
  (SetupProgress(), false),
  (SetupProgress(extensionState: .enabled(version: nil), filter: .notInstalled), false),
  (SetupProgress(extensionState: .enabled(version: nil), filter: .off), false),
  (SetupProgress(extensionState: .awaitingApproval, filter: .on), false),
  (on, true),
  (
    SetupProgress(extensionState: .enabled(version: nil), filter: .on, update: .restartNeeded), true
  ),
])
func servesWhenEnabledWithTheFilterOn(setup: SetupProgress, serves: Bool) {
  #expect(setup.extensionServes == serves)
}

/// The setup changes that make the app check its connection at once, and some that do not.
@Test(arguments: [
  // Activated, or found enabled at launch.
  (SetupProgress(), SetupProgress(extensionState: .enabled(version: nil)), true),
  (
    SetupProgress(extensionState: .requested),
    SetupProgress(extensionState: .enabled(version: nil)), true
  ),
  // Replaced: the update finished, with or without a restart to come.
  (
    SetupProgress(
      extensionState: .enabled(version: "1"), filter: .on, update: .updating(from: "1", to: "2")),
    on, true
  ),
  (
    SetupProgress(
      extensionState: .enabled(version: "1"), filter: .on, update: .updating(from: "1", to: "2")),
    SetupProgress(extensionState: .enabled(version: "1"), filter: .on, update: .restartNeeded), true
  ),
  // The filter saved on, or kept.
  (SetupProgress(extensionState: .enabled(version: nil), filter: .notInstalled), on, true),
  (
    SetupProgress(
      extensionState: .enabled(version: nil), filter: .on, confirmation: .counting(secondsLeft: 3)),
    SetupProgress(extensionState: .enabled(version: nil), filter: .on, confirmation: .kept), true
  ),
  // Nothing that can bring the extension up.
  (on, on, false),
  (SetupProgress(extensionState: .enabled(version: nil), filter: .on), on, false),
  (
    on,
    SetupProgress(
      extensionState: .enabled(version: "0.1.0 (3)"), filter: .on,
      update: .updating(from: "1", to: "2")),
    false
  ),
  (on, SetupProgress(extensionState: .enabled(version: "0.1.0 (3)"), filter: .off), false),
  (SetupProgress(), SetupProgress(extensionState: .awaitingApproval), false),
  (
    SetupProgress(
      extensionState: .enabled(version: nil), filter: .on, confirmation: .counting(secondsLeft: 4)),
    SetupProgress(
      extensionState: .enabled(version: nil), filter: .on, confirmation: .counting(secondsLeft: 3)),
    false
  ),
])
func setupChangesThatAskToReconnect(old: SetupProgress, new: SetupProgress, asks: Bool) {
  #expect(new.asksToReconnect(after: old) == asks)
}

/// What a setup change does to the checks: a countdown tick leaves a waiting retry alone, so it is
/// not put off every second; a change in whether the extension should answer reschedules.
@Test(arguments: [
  (SetupProgress(), on, SetupProgress.ConnectionCheck.now),
  (
    SetupProgress(
      extensionState: .enabled(version: nil), filter: .on, confirmation: .counting(secondsLeft: 4)),
    SetupProgress(
      extensionState: .enabled(version: nil), filter: .on, confirmation: .counting(secondsLeft: 3)),
    .leave
  ),
  (on, on, .leave),
  (on, SetupProgress(extensionState: .enabled(version: "0.1.0 (3)"), filter: .off), .reschedule),
  (on, SetupProgress(extensionState: .notInstalled, filter: .on), .reschedule),
  (SetupProgress(), SetupProgress(extensionState: .awaitingApproval), .leave),
])
func setupChangesAndTheChecks(
  old: SetupProgress, new: SetupProgress, check: SetupProgress.ConnectionCheck
) {
  #expect(new.connectionCheck(after: old) == check)
}
