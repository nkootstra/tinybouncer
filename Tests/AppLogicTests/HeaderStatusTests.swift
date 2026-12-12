import AppLogic
import ExtensionLogic
import Foundation
import Testing

private let enabled = Progress.Extension.enabled(version: "0.1.0 (3)")

private let pills: [(Progress, String)] = [
  (Progress(), "Checking"),
  (Progress(extensionState: .notInstalled, filter: .notInstalled), "Not installed"),
  (Progress(extensionState: .awaitingApproval, filter: .notInstalled), "Needs approval"),
  (Progress(extensionState: enabled, filter: .on), "Filter on"),
  (
    Progress(extensionState: enabled, filter: .on, confirmation: .counting(secondsLeft: 20)),
    "Filter on, not kept yet"
  ),
  (Progress(extensionState: enabled, filter: .on, confirmation: .kept), "Filter on"),
  (Progress(extensionState: enabled, filter: .on, confirmation: .removing), "Removing filter"),
  (Progress(extensionState: enabled, filter: .off), "Filter off"),
  (
    Progress(extensionState: enabled, filter: .on, update: .updating(from: "1", to: "2")),
    "Updating"
  ),
  (Progress(extensionState: enabled, filter: .on, update: .restartNeeded), "Restart needed"),
]

@Test(arguments: pills)
func thePillIsAFewWords(progress: Progress, text: String) {
  #expect(HeaderPill(progress).text == text)
  let needsAction = ["Restart needed", "Needs approval", "Not installed", "Filter off"]
  let hint = HeaderPill(progress).hint
  #expect((hint != nil) == (needsAction + ["Filter on, not kept yet"]).contains(text))
  if needsAction.contains(text) { #expect(hint?.hasSuffix(".") == true) }
}

private let notes: [(EnforcementStage?, String)] = [
  (
    .enforce,
    "Development build: rules are enforced; a deny rule drops the connections it matches."
  ),
  (
    .shadow,
    "Development build: rules are only logged (shadow); the filter still drops only example.com"
      + " and its subdomains."
  ),
]

private let notReached =
  "Development build: whether this build blocks or only logs rules is not known until the app"
  + " reaches the extension."

private let unread =
  "Development build: whether this build blocks or only logs rules is not known yet. Refresh"
  + " Recent Flows to see which."

@Test(arguments: [
  (ConnectionState.notReached, EnforcementStage?.none, notReached),
  (.notReached, .shadow, notReached),
  (.notReached, .enforce, notReached),
  (.checking, .shadow, notReached),
  (.refused, .enforce, notReached),
  (.notThisBuild, .shadow, notReached),
  (.otherRelease, .enforce, notReached),
  (.connected, nil, unread),
  (.connected, .enforce, notes[0].1),
  (.connected, .shadow, notes[1].1),
])
func theDevelopmentNoteSaysOnlyWhatIsTrue(
  connection: ConnectionState, stage: EnforcementStage?, sentence: String
) {
  #expect(DevelopmentNote(stage: stage, connection: connection).sentence == sentence)
}

private func record(_ seconds: Double, stage: EnforcementStage?) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: seconds), direction: .outbound, socketProtocol: 6,
    remotePort: 443, hasHostname: true, verdict: .allow, identity: .skipped,
    policy: stage.map { PolicyOutcome.allowed(.noPolicy, stage: $0) })
}

@Test func theStageComesFromTheNewestRecordWithAnOutcome() {
  let records = [
    record(1, stage: .shadow), record(3, stage: .enforce), record(5, stage: nil),
  ]
  #expect(DevelopmentNote.stage(in: records) == .enforce)
  #expect(DevelopmentNote.stage(in: [record(5, stage: nil)]) == nil)
  #expect(DevelopmentNote.stage(in: []) == nil)
}

@Test func aStageReadBeforeALostConnectionIsForgotten() {
  var reading = StageReading()
  reading.connectionChanged(to: .connected)
  reading.read([record(1, stage: .shadow)])
  #expect(reading.stage == .shadow)
  reading.read([record(2, stage: nil)])
  #expect(reading.stage == .shadow)
  reading.connectionChanged(to: .notReached)
  #expect(reading.stage == nil)
  reading.connectionChanged(to: .connected)
  #expect(reading.stage == nil)
}
