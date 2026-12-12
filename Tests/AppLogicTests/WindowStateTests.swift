import AppLogic
import ExtensionLogic
import Foundation
import Testing

private let on = Progress.Extension.enabled(version: "0.1.0 (3)")

/// The state, whether the app may activate, whether an uninstall runs, and the one next action.
private let nextActions: [(Progress, Bool, Bool, Progress.NextAction?)] = [
  (Progress(), false, false, .showInFinder),
  (Progress(filter: .on), false, false, .showInFinder),
  (Progress(extensionState: .notInstalled, filter: .notInstalled), true, false, .install),
  (Progress(extensionState: .requested, filter: .notInstalled), true, false, nil),
  (Progress(extensionState: .awaitingApproval, filter: .notInstalled), true, false, .openSettings),
  (Progress(extensionState: on, filter: .notInstalled, save: .saving), true, false, nil),
  (Progress(extensionState: on, filter: .notInstalled, save: .denied), true, false, .tryAgain),
  (
    Progress(extensionState: on, filter: .on, confirmation: .counting(secondsLeft: 30)), true,
    false, .keepFilter
  ),
  (Progress(extensionState: on, filter: .on, confirmation: .kept), true, false, nil),
  (Progress(extensionState: on, filter: .off), true, false, .install),
  (Progress(extensionState: on, filter: .unknown), true, false, nil),
  (Progress(extensionState: .notInstalled, filter: .notInstalled), true, true, nil),
  (
    Progress(extensionState: on, filter: .on, update: .updating(from: "1", to: "2")), true, false,
    nil
  ),
]

@Test(arguments: nextActions)
func oneNextActionAtATime(
  progress: Progress, canActivate: Bool, uninstalling: Bool, expected: Progress.NextAction?
) {
  #expect(progress.nextAction(canActivate: canActivate, uninstalling: uninstalling) == expected)
}

private let headlines: [(Progress, String)] = [
  (Progress(), "Checking the filter…"),
  (
    Progress(extensionState: .notInstalled, filter: .notInstalled),
    "The filter is off. Install Filter starts it."
  ),
  (
    Progress(extensionState: .awaitingApproval, filter: .notInstalled),
    "Waiting for your approval in System Settings."
  ),
  (Progress(extensionState: on, filter: .notInstalled, save: .saving), "Setting up the filter…"),
  (
    Progress(extensionState: on, filter: .on, confirmation: .counting(secondsLeft: 9)),
    "The filter is on and waits to be kept."
  ),
  (Progress(extensionState: on, filter: .on), "The filter is on."),
  (
    Progress(extensionState: on, filter: .on, confirmation: .removing),
    "The filter is being removed."
  ),
  (
    Progress(extensionState: on, filter: .off),
    "The filter is installed but turned off. Install Filter turns it on."
  ),
  (
    Progress(extensionState: on, filter: .on, update: .restartNeeded),
    "Restart the Mac to finish updating the filter."
  ),
]

@Test(arguments: headlines)
func theHeadlineSaysTheStateInPlainWords(progress: Progress, headline: String) {
  #expect(progress.headline == headline)
}

/// Every error shows under a step that exists.
@Test(arguments: StepErrors.Step.allCases)
func eachErrorBelongsUnderAStep(step: StepErrors.Step) {
  #expect(Progress().steps.indices.contains(Progress.stepIndex(for: step)))
}

private func record(
  _ identity: FlowIdentity, verdict: FlowVerdict = .allow, onBehalf: Bool = false
) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: 0), direction: .outbound, socketProtocol: 6,
    remotePort: 443, hasHostname: true, verdict: verdict, identity: identity,
    onBehalfOfApp: onBehalf)
}

@Test func aRowNamesTheProgramTheConnectionAndTheVerdict() {
  let row = FlowColumns(
    record(.code(codeID: "EXAMPLE123/com.example.app", anchor: "developerID")), id: 7)
  #expect(row.id == 7)
  #expect(row.program == "EXAMPLE123/com.example.app")
  #expect(row.destination == "Given")
  #expect(row.connection == "TCP out, port 443")
  #expect(row.verdict == "Allowed")
  #expect(FlowColumns(record(.gone, verdict: .drop), id: 0).verdict == "Dropped")
  #expect(
    FlowColumns(record(.noToken, onBehalf: true), id: 0).program == "No audit token (on its behalf)"
  )
}

/// A code ID is whatever the code's builder chose: control characters are escaped, never shown.
@Test(arguments: [
  FlowIdentity.code(codeID: "evil\u{1B}[2Japp\nline", anchor: "none"),
  .code(codeID: nil, anchor: "x\u{7}y"),
  .issue("bad\u{1B}]0;title\u{7}"),
])
func theProgramColumnEscapesAttackerText(identity: FlowIdentity) {
  let program = FlowColumns(record(identity), id: 0).program
  #expect(!program.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })
}

@Test func aLongCodeIDIsCapped() {
  let long = String(repeating: "a", count: 5000)
  let program = FlowColumns(record(.code(codeID: long, anchor: "none")), id: 0).program
  #expect(program.unicodeScalars.count <= FlowLine.valueLimit + 1)
}
