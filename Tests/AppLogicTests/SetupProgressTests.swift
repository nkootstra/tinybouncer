import AppLogic
import Testing

typealias Progress = SetupProgress

/// The statuses of the four steps, one letter each: pending, current, done, failed.
private func statuses(_ progress: Progress) -> String {
  String(
    progress.steps.map { step -> Character in
      switch step.status {
      case .pending: "p"
      case .current: "c"
      case .done: "d"
      case .failed: "f"
      }
    })
}

private let enabled = Progress.Extension.enabled(version: "0.1.0 (3)")

/// The first run from launch to Keep filter, and the states around it.
private let firstRun: [(Progress, String)] = [
  (Progress(), "pppp"),
  (Progress(extensionState: .notInstalled, filter: .notInstalled), "pppp"),
  (Progress(extensionState: .requested, filter: .notInstalled), "cppp"),
  (Progress(extensionState: .awaitingApproval, filter: .notInstalled), "cppp"),
  (Progress(extensionState: enabled, filter: .notInstalled), "dcpp"),
  (Progress(extensionState: .enabled(version: nil), filter: .notInstalled), "dcpp"),
  (Progress(extensionState: enabled, filter: .notInstalled, save: .saving), "dcpp"),
  (Progress(extensionState: enabled, filter: .notInstalled, save: .denied), "dfpp"),
  (
    Progress(extensionState: enabled, filter: .on, confirmation: .counting(secondsLeft: 42)), "dddc"
  ),
  (Progress(extensionState: enabled, filter: .on, confirmation: .kept), "dddd"),
  // Kept in an earlier run: one nobody kept would be being removed.
  (Progress(extensionState: enabled, filter: .on), "dddd"),
  (Progress(extensionState: enabled, filter: .on, confirmation: .removing), "dddf"),
  (Progress(extensionState: enabled, filter: .off), "ddfp"),
  (Progress(extensionState: .notEnabled, filter: .notInstalled), "fppp"),
  (Progress(extensionState: .activatedAfterRestart, filter: .notInstalled), "cppp"),
  (Progress(extensionState: .uninstalling, filter: .notInstalled), "pppp"),
  (Progress(extensionState: .deactivatedAfterRestart, filter: .notInstalled), "pppp"),
  // A failed request fails its step.
  (Progress(extensionState: .requested, failed: [.activateExtension]), "fppp"),
  (Progress(extensionState: .notInstalled, failed: [.activateExtension]), "fppp"),
  (Progress(extensionState: enabled, failed: [.activateExtension]), "dppp"),
  (Progress(extensionState: enabled, filter: .notInstalled, failed: [.enableFilter]), "dcfp"),
]

@Test func theStepsAreTheFirstRunInOrder() {
  #expect(
    Progress().steps.map(\.title) == [
      "Extension approved", "Filtering allowed", "Filter on", "Filter kept",
    ])
}

@Test(arguments: firstRun)
func eachStateShowsItsSteps(progress: Progress, expected: String) {
  #expect(statuses(progress) == expected)
}

/// The message of a failed request stays in the error lines and is not repeated in the list.
@Test func aFailedRequestDoesNotRepeatItsError() {
  let progress = Progress(
    extensionState: .requested, filter: .notInstalled, failed: [.activateExtension, .enableFilter])
  #expect(progress.steps[0].detail == nil)
  #expect(progress.steps[2].detail == nil)
}

/// Before the first save the list says macOS will ask; after a refusal it says what was answered
/// and offers Try again.
@Test func theAllowStepSaysWhatMacOSAsksAndWhatWasAnswered() {
  let before = Progress(extensionState: .requested, filter: .notInstalled)
  #expect(before.steps[1].detail == Progress.allowSentence)
  #expect(!before.offersTryAgain)
  let current = Progress(extensionState: enabled, filter: .notInstalled, save: .saving)
  #expect(current.steps[1].detail == Progress.allowSentence)
  #expect(!current.offersTryAgain)
  let denied = Progress(extensionState: enabled, filter: .notInstalled, save: .denied)
  #expect(denied.steps[1].detail?.contains("was told not to allow") == true)
  #expect(denied.offersTryAgain)
  let saved = Progress(extensionState: enabled, filter: .on)
  #expect(saved.steps[1].detail == nil)
}

private let updates: [(Progress.Update, Bool?, Progress.Update)] = [
  // nil: the activation failed.
  (.updating(from: "1", to: "2"), false, .none),
  (.updating(from: "1", to: "2"), true, .restartNeeded),
  (.updating(from: "1", to: "2"), nil, .none),
  // An activation that replaced nothing changes nothing.
  (.none, true, .none),
  (.restartNeeded, false, .restartNeeded),
  (.restartNeeded, nil, .restartNeeded),
]

@Test(arguments: updates)
func aReplacementEndsWhenItsActivationDoes(
  before: Progress.Update, afterRestart: Bool?, after: Progress.Update
) {
  let result = afterRestart.map { before.finished(afterRestart: $0) } ?? before.failed()
  #expect(result == after)
}

/// While replacing, and when a restart is needed for it, the extension step says so.
@Test func aReplacementIsSaidPlainly() {
  let updating = Progress(
    extensionState: enabled, filter: .on, update: .updating(from: "0.1.0 (3)", to: "0.1.0 (4)"))
  #expect(updating.steps[0].status == .current)
  #expect(updating.steps[0].detail?.hasPrefix("Updating the filter…") == true)
  let restart = Progress(extensionState: enabled, filter: .on, update: .restartNeeded)
  #expect(restart.steps[0].status == .current)
  #expect(restart.steps[0].detail?.hasPrefix("Restart the Mac to finish updating") == true)
  #expect(Progress(extensionState: enabled, filter: .on).steps[0].status == .done)
  // A new version that needs approval keeps the directions in view.
  let approving = Progress(
    extensionState: .awaitingApproval, update: .updating(from: "0.1.0 (3)", to: "0.1.0 (4)"))
  #expect(approving.steps[0].detail?.hasPrefix("Updating the filter…") == true)
  #expect(approving.steps[0].detail?.contains(Progress.approvalSentence) == true)
}

@Test func waitingForApprovalSaysWhereTheSwitchIs() {
  let progress = Progress(extensionState: .awaitingApproval)
  #expect(progress.awaitsApproval)
  #expect(progress.steps[0].detail?.contains("info button next to Network Extensions") == true)
  #expect(!Progress(extensionState: .requested).awaitsApproval)
}

private func copy(
  _ version: String, enabled: Bool = false, awaiting: Bool = false, uninstalling: Bool = false
) -> Progress.Copy {
  Progress.Copy(
    version: version, isEnabled: enabled, isAwaitingUserApproval: awaiting,
    isUninstalling: uninstalling)
}

private let lookUps: [([Progress.Copy], Progress.Extension)] = [
  ([], .notInstalled),
  ([copy("1", enabled: true)], .enabled(version: "1")),
  ([copy("1", awaiting: true)], .awaitingApproval),
  ([copy("1", uninstalling: true)], .uninstalling),
  ([copy("1")], .notEnabled),
  // A new version waiting for approval beside the old one, which still runs.
  ([copy("2", awaiting: true), copy("1", enabled: true)], .enabled(version: "1")),
]

@Test(arguments: lookUps)
func theLookUpPicksTheCopyThatCounts(found: [Progress.Copy], expected: Progress.Extension) {
  #expect(Progress.Extension(found: found) == expected)
}

@Test func aLongVersionIsCapped() {
  let found = Progress.Extension(found: [copy(String(repeating: "9", count: 500), enabled: true)])
  guard case .enabled(let version?) = found else {
    Issue.record("not enabled with a version")
    return
  }
  #expect(version.count == 60)
}
