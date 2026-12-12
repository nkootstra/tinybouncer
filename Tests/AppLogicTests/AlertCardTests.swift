import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func alert(
  _ number: Int = 1, code: String? = "ABCDE12345/com.example.app", path: String? = nil,
  host: String? = "api.example.com", address: String? = nil, port: UInt16? = 443,
  protocol: NetworkProtocol = .tcp, kind: AlertKind = .single, status: AlertStatus = .open,
  waiting: Int = 1, places: Int = 1, missedFlows: Int = 0, at seconds: Double = 0
) -> ConnectionAlert {
  ConnectionAlert(
    id: UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", number))!, kind: kind,
    status: status, openedAt: start.addingTimeInterval(seconds),
    codeID: code.flatMap { CodeID($0) },
    path: path, hostname: host, address: address.flatMap { InternetAddress($0) }, port: port,
    protocol: `protocol`, places: places, waiting: waiting, missedFlows: missedFlows, issues: [])
}

// MARK: What the card says

@Test func aSignedProgramIsShownWithItsSigningIdentifierAndCodeID() {
  let card = AlertCard(alert())
  #expect(card.program == .signed)
  #expect(card.programFields.map(\.label) == ["Program", "Signed as"])
  #expect(card.programFields.map(\.value) == ["com.example.app", "ABCDE12345/com.example.app"])
  #expect(card.host.value == "api.example.com" && card.port.value == "443")
  #expect(card.networkProtocol.value == "TCP")
  #expect(card.waiting == "1 connection waiting")
  #expect(card.canAnswer)
}

@Test func anApplePlatformProgramIsLabelledAsOne() {
  let card = AlertCard(alert(code: "apple/com.apple.Safari"))
  #expect(card.program == .apple)
  #expect(card.headline == "An Apple program wants to connect")
  #expect(card.programFields.first?.value == "com.apple.Safari")
}

private struct ProgramRow: Sendable {
  let alert: ConnectionAlert
  let program: AlertCard.Program
  let headline: String
}

private let programRows: [ProgramRow] = [
  ProgramRow(
    alert: alert(code: "cdhash/" + String(repeating: "a", count: 40)), program: .adHoc,
    headline: "A program with no maker you can check wants to connect"),
  ProgramRow(
    alert: alert(code: nil, path: "/tmp/tool"), program: .unsigned,
    headline: "A program that is not signed wants to connect"),
  ProgramRow(
    alert: alert(code: nil, path: nil), program: .unknown,
    headline: "A program Tiny Bouncer cannot identify wants to connect"),
]

@Test(arguments: programRows) private func eachKindOfProgramIsNamedForWhatItIs(_ row: ProgramRow) {
  let card = AlertCard(row.alert)
  #expect(card.program == row.program && card.headline == row.headline)
}

/// Everything a program or a flow chose is escaped and capped, so it cannot pose as the app's
/// words.
@Test func textFromTheFlowIsEscaped() {
  let card = AlertCard(
    alert(
      code: nil, path: "/tmp/Allow\u{202E}\nAlways", host: "evil\u{0}.example\r\nAllow"))
  let shownValues = card.programFields.map(\.value) + [card.host.value]
  for value in shownValues {
    #expect(!value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x202E })
  }
  #expect(card.host.label == "Host" && card.programFields.first?.label == "Executable")
}

@Test func anAddressIsShownWhenThereIsNoName() {
  let card = AlertCard(alert(host: nil, address: "192.0.2.7"))
  #expect(card.host.label == "Address" && card.host.value == "192.0.2.7")
  let none = AlertCard(alert(host: nil, address: nil, port: nil))
  #expect(none.host.value == "not known" && none.port.value == "none")
}

@Test func theWaitingLineSaysWhatWaits() {
  #expect(AlertCard(alert(waiting: 3)).waiting == "3 connections waiting")
  #expect(
    AlertCard(alert(kind: .summary, waiting: 2, places: 5)).waiting
      == "2 connections waiting, to 5 places")
  #expect(
    AlertCard(alert(status: .missed, waiting: 0, missedFlows: 7)).waiting
      == "7 connections went through while you were away.")
}

@Test func anAlertOfAKindOrStatusThisAppDoesNotKnowCannotBeAnswered() throws {
  var newer = alert()
  newer.status = .unknown(.string("snoozed"))
  #expect(!AlertCard(newer).canAnswer)
  #expect(AlertChoices(AlertCard(newer)).servers.isEmpty)
  newer = alert()
  newer.kind = .unknown(.string("group"))
  #expect(!AlertCard(newer).canAnswer)
  #expect(AlertChoices(AlertCard(newer)).durations.isEmpty)
  #expect(!AlertSelection(AlertChoices(AlertCard(newer))).canSend)
}

// MARK: What may be picked

@Test func theChoicesFollowTheFacts() {
  let full = AlertChoices(AlertCard(alert()))
  #expect(full.servers == [.thisHost, .wholeDomain, .anyServer])
  #expect(full.ports == [.thisPort, .anyPort])
  #expect(full.durations == [.once, .hours(1), .untilQuit, .always])
  #expect(full.domain == "example.com" && full.host == "api.example.com")

  let byAddress = AlertChoices(AlertCard(alert(host: nil, address: "192.0.2.7")))
  #expect(byAddress.servers == [.thisHost, .anyServer] && byAddress.domain == nil)
  #expect(byAddress.host == "192.0.2.7")

  let nothing = AlertChoices(AlertCard(alert(host: nil, address: nil, port: nil)))
  #expect(nothing.servers == [.anyServer] && nothing.ports == [.anyPort])

  let singleLabel = AlertChoices(AlertCard(alert(host: "printer")))
  #expect(singleLabel.servers == [.thisHost, .anyServer])

  let summary = AlertChoices(AlertCard(alert(kind: .summary, places: 4)))
  #expect(summary.servers == [.thisHost, .anyServer])

  let unknown = AlertChoices(AlertCard(alert(code: nil, path: nil)))
  #expect(unknown.durations == [.once])
}

@Test func aMissedAlertOffersOnlyWhatMakesARule() {
  let card = AlertCard(alert(status: .missed, waiting: 0, missedFlows: 3))
  #expect(card.isMissed && card.canAnswer)
  #expect(AlertChoices(card).durations == [.hours(1), .untilQuit, .always])
  // Its first pick lasts for ever, as any alert's does: this host and port only, never nothing.
  #expect(AlertSelection(AlertChoices(card)).choice.duration == .always)
}

// MARK: The defaults and what needs Touch ID

@Test func theDefaultsAreAllowThisHostThisPortForEver() {
  let selection = AlertSelection(AlertChoices(AlertCard(alert())))
  #expect(
    selection.choice
      == AlertChoice(verdict: .allow, server: .thisHost, port: .thisPort, duration: .always))
  #expect(!selection.needsPresence)
}

/// An alert that offers no `always` starts at its first duration, so a selection stays valid.
@Test func theDefaultDurationIsOneTheAlertOffers() {
  let unknown = AlertCard(alert(code: nil, path: nil))
  #expect(AlertSelection(AlertChoices(unknown)).choice.duration == .once)
}

@Test func aSelectionNeverNamesWhatTheAlertDoesNotOffer() {
  var selection = AlertSelection(AlertChoices(AlertCard(alert(host: nil, address: nil))))
  selection.set(server: .wholeDomain)
  selection.set(server: .thisHost)
  selection.set(duration: .untilLogout)
  selection.set(duration: .hours(48))
  #expect(selection.choice.server == .anyServer)
  #expect(selection.choice.duration == .always)
}

private struct PresenceRow: Sendable {
  let name: String
  let verdict: AlertVerdict
  let server: AlertServer
  let port: AlertPort
  let duration: AlertDuration
  let needed: Bool
}

private let presenceRows: [PresenceRow] = [
  PresenceRow(
    name: "deny anything", verdict: .deny, server: .anyServer, port: .anyPort, duration: .always,
    needed: false),
  PresenceRow(
    name: "allow once", verdict: .allow, server: .thisHost, port: .thisPort, duration: .once,
    needed: false),
  PresenceRow(
    name: "allow an hour", verdict: .allow, server: .thisHost, port: .thisPort, duration: .hours(1),
    needed: false),
  PresenceRow(
    name: "allow until quit", verdict: .allow, server: .thisHost, port: .thisPort,
    duration: .untilQuit, needed: false),
  PresenceRow(
    name: "allow always", verdict: .allow, server: .thisHost, port: .thisPort, duration: .always,
    needed: false),
  PresenceRow(
    name: "allow the domain", verdict: .allow, server: .wholeDomain, port: .thisPort,
    duration: .once, needed: true),
  PresenceRow(
    name: "allow any server", verdict: .allow, server: .anyServer, port: .thisPort, duration: .once,
    needed: true),
  PresenceRow(
    name: "allow any port", verdict: .allow, server: .thisHost, port: .anyPort, duration: .once,
    needed: true),
]

@Test(arguments: presenceRows) private func onlyABroadAllowNeedsThePerson(
  _ row: PresenceRow
) {
  var selection = AlertSelection(AlertChoices(AlertCard(alert())))
  selection.set(verdict: row.verdict)
  selection.set(server: row.server)
  selection.set(port: row.port)
  selection.set(duration: row.duration)
  #expect(selection.needsPresence == row.needed)
}

@Test func theReasonIsTheAppsOwnWordsWithTheHostEscaped() {
  var selection = AlertSelection(AlertChoices(AlertCard(alert(host: "a\nAllow.example.com"))))
  selection.set(verdict: .allow)
  selection.set(port: .anyPort)
  selection.set(duration: .always)
  let reason = AlertWords.reason(selection, alert: alert(host: "a\nAllow.example.com"))
  #expect(reason.hasPrefix("allow a program to reach "))
  #expect(!reason.contains("\n"))
  #expect(reason.hasSuffix("on any port for ever"))
}

// MARK: The queue

@Test func theQueueShowsTheOldestOpenAlertAndCountsTheRest() {
  let queue = AlertQueue([
    alert(2, at: 5), alert(1, at: 1), alert(3, at: 9), alert(4, status: .missed, at: 0),
  ])
  #expect(queue.current?.id == alert(1).id)
  #expect(queue.open.map(\.id) == [alert(1).id, alert(2).id, alert(3).id])
  #expect(queue.missed.count == 1)
  #expect(queue.behind == 2 && queue.queueWords == "2 more waiting")
  #expect(queue.badge == "3")
  #expect(queue.accessibilitySuffix == ", 3 connection alerts waiting")
  #expect(AlertQueue.empty.badge == nil && AlertQueue.empty.current == nil)
  #expect(AlertQueue([alert()]).queueWords == nil)
}

@Test func theDockBadgeCountsAlertsAndProposalsTogether() {
  let queue = AlertQueue([alert(1), alert(2), alert(3, status: .missed)])
  #expect(queue.badge(withProposals: 3) == "5")
  #expect(queue.badge(withProposals: 0) == "2")
  #expect(AlertQueue.empty.badge(withProposals: 1) == "1")
  #expect(AlertQueue.empty.badge(withProposals: 0) == nil)
}

@Test func onlyNewAlertsAreAnnouncedAndNotTheFirstRead() {
  var arrivals = AlertArrivals()
  #expect(arrivals.read(AlertQueue([alert(1)])).isEmpty)
  #expect(arrivals.read(nil).isEmpty)
  #expect(arrivals.read(AlertQueue([alert(1), alert(2)])).map(\.id) == [alert(2).id])
  #expect(arrivals.read(AlertQueue([alert(1), alert(2)])).isEmpty)
  #expect(arrivals.read(AlertQueue([alert(2)])).isEmpty)
}

@Test func theNoticeNamesTheProgramAndPlaceAndOffersNoAction() {
  let one = AlertNotice.notices(for: [AlertCard(alert(host: "a\nb.example.com"))])
  #expect(one.count == 1 && one[0].title == "A program wants to connect")
  #expect(!one[0].body.contains("\n"))
  #expect(one[0].body.contains("com.example.app"))
  let many = AlertNotice.notices(for: (1...5).map { AlertCard(alert($0)) })
  #expect(many.count == 1 && many[0].title == "5 programs want to connect")
}

// MARK: The panel's rules

@Test func buttonsWaitOneSecondForEachAlertShown() {
  var lockout = AlertLockout()
  let first = alert(1).id
  let second = alert(2).id
  #expect(!lockout.isOpen(at: start))
  lockout.show(first, at: start)
  #expect(!lockout.isOpen(at: start.addingTimeInterval(0.9)))
  #expect(lockout.isOpen(at: start.addingTimeInterval(1)))
  // The next alert in the queue starts the wait over; the same one does not.
  lockout.show(first, at: start.addingTimeInterval(5))
  #expect(lockout.isOpen(at: start.addingTimeInterval(5)))
  lockout.show(second, at: start.addingTimeInterval(6))
  #expect(!lockout.isOpen(at: start.addingTimeInterval(6.5)))
  #expect(lockout.isOpen(at: start.addingTimeInterval(7)))
  lockout.show(nil, at: start.addingTimeInterval(8))
  #expect(!lockout.isOpen(at: start.addingTimeInterval(20)))
}

@Test func noKeyAllowsAndEscapeDeniesOnce() {
  #expect(PanelKey.escape.action == .denyOnce)
  for key in PanelKey.allCases where key != .escape {
    #expect(key.action == .nothing)
  }
}

@Test func theWatchBacksOffAfterFailuresAndStartsOverWhenAnswered() {
  var schedule = AlertWatchSchedule()
  #expect(schedule.next(afterWaitFailed: false) == .zero)
  #expect(schedule.next(afterWaitFailed: true) == .seconds(2))
  #expect(schedule.next(afterWaitFailed: true) == .seconds(4))
  for _ in 0..<10 { _ = schedule.next(afterWaitFailed: true) }
  #expect(schedule.next(afterWaitFailed: true) == AlertWatchSchedule.longest)
  #expect(schedule.next(afterWaitFailed: false) == .zero)
  #expect(schedule.next(afterWaitFailed: true) == .seconds(2))
}
