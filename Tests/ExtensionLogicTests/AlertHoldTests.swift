import ControlAPI
import ExtensionLogic
import Foundation
import Testing
import TinyBouncerCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func id(_ number: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", number))!
}

private func connection(
  host: String = "a.example.com", port: UInt16 = 443, program: String = "apple/com.example.app"
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: ProcessIdentity(codeID: CodeID(program), path: nil), owner: .me,
    remoteHostname: host, port: port, protocol: .tcp, direction: .outgoing)
}

private func outcome(
  _ verdict: Evaluation.Verdict?, _ reason: PolicyReason, stage: EnforcementStage = .enforce
) -> PolicyOutcome {
  PolicyOutcome(verdict: verdict, reason: reason, stage: stage)
}

// MARK: Whether to hold

private struct AskRow: CustomTestStringConvertible, Sendable {
  let name: String
  let outcome: PolicyOutcome
  var appConnected = true
  var canResume = true
  var identified = true
  let expected: AskDecision
  var testDescription: String { name }
}

private let askRows: [AskRow] = [
  AskRow(
    name: "an ask in enforce with an app is held", outcome: outcome(.ask, .ask), expected: .hold),
  AskRow(
    name: "shadow holds nothing and says it would ask",
    outcome: outcome(.ask, .ask, stage: .shadow), expected: .wouldAsk),
  AskRow(
    name: "shadow without an app is still only a would-ask",
    outcome: outcome(.ask, .ask, stage: .shadow), appConnected: false, expected: .wouldAsk),
  AskRow(
    name: "no app means no hold", outcome: outcome(.ask, .ask), appConnected: false,
    expected: .unasked(.noAppToAsk)),
  AskRow(
    name: "a flow that cannot be paused is not held", outcome: outcome(.ask, .ask),
    canResume: false, expected: .unasked(.askNotHeld)),
  AskRow(
    name: "an unidentified program is not held", outcome: outcome(.ask, .ask),
    identified: false, expected: .unasked(.askNotHeld)),
  AskRow(
    name: "an ask rule the mode overrode is no question", outcome: outcome(.ask, .modeAllow),
    expected: .notAsked),
  AskRow(name: "allow is no question", outcome: outcome(.allow, .allowRule), expected: .notAsked),
  AskRow(name: "deny is no question", outcome: outcome(.deny, .denyRule), expected: .notAsked),
  AskRow(name: "no verdict is no question", outcome: outcome(nil, .noPolicy), expected: .notAsked),
]

@Test(arguments: askRows) private func theDecisionToHold(_ row: AskRow) {
  #expect(
    AskDecision.decide(
      row.outcome, appConnected: row.appConnected, canResume: row.canResume,
      identified: row.identified) == row.expected)
}

/// An ask is never turned into a drop by anything but the person's answer.
@Test func onlyADenyAnswerDrops() {
  #expect(PolicyOutcome.answered(.deny, rule: nil).drops)
  #expect(!PolicyOutcome.answered(.allow, rule: nil).drops)
  #expect(PolicyOutcome.answered(.deny, rule: nil).reason == .answeredDeny)
  #expect(outcome(.ask, .ask).with(reason: .noAppToAsk).drops == false)
}

@Test func theWaitsAndWhatNobodyAnsweringGets() {
  #expect(AlertPolicy.wait(for: 6) == .seconds(30))
  #expect(AlertPolicy.wait(for: 17) == .seconds(8))
  #expect(AlertPolicy.udpWait < .seconds(10))
  #expect(AlertPolicy.onNoAnswer == .allow)
  #expect(AlertPolicy.capacity == 128)
}

// MARK: The held flows

private func flow(_ number: Int) -> UUID { id(1000 + number) }

/// Each held flow leaves by exactly one way: the answer, its own wait or the stop.
@Test func eachFlowLeavesExactlyOnce() {
  var hold = AlertHold<String>()
  let first = hold.hold("one", as: flow(1), connection: connection(), at: start, newID: id(1))
  let second = hold.hold("two", as: flow(2), connection: connection(), at: start, newID: id(2))
  #expect(first == .held(alert: id(1), opened: true))
  #expect(second == .held(alert: id(1), opened: false))
  #expect(hold.count == 2)

  let timedOut = hold.leave(flow(1), at: start.addingTimeInterval(30))
  let answered = hold.answered(id(1))
  let late = hold.leave(flow(2), at: start.addingTimeInterval(31))
  #expect(timedOut == "one")
  #expect(answered == ["two"])
  #expect(late == nil)
  #expect(hold.count == 0)
  #expect(hold.answered(id(1)).isEmpty)
}

@Test func theStopTakesEveryFlowAndHoldsNoMore() {
  var hold = AlertHold<Int>()
  _ = hold.hold(1, as: flow(1), connection: connection(), at: start, newID: id(1))
  _ = hold.hold(
    2, as: flow(2), connection: connection(host: "b.example.com"), at: start, newID: id(2))
  let taken = hold.stop()
  let after = hold.hold(3, as: flow(3), connection: connection(), at: start, newID: id(3))
  #expect(taken.sorted() == [1, 2])
  #expect(after == .notHeld(.stopped))
  #expect(hold.alerts.isEmpty && hold.isStopped)
  #expect(hold.leave(flow(1), at: start) == nil)
}

@Test func theLastFlowToLeaveMissesTheAlertAndItsPlaceIsRemembered() {
  var hold = AlertHold<Int>()
  _ = hold.hold(1, as: flow(1), connection: connection(), at: start, newID: id(1))
  _ = hold.leave(flow(1), at: start.addingTimeInterval(30))
  #expect(hold.alerts.first?.status == .missed(since: start.addingTimeInterval(30)))
  let retry = hold.hold(
    2, as: flow(2), connection: connection(), at: start.addingTimeInterval(40), newID: id(2))
  #expect(retry == .notHeld(.remembered))
  #expect(hold.count == 0)
}

@Test func aFullPoolHoldsNoMoreAndTheAlertSaysSo() {
  var hold = AlertHold<Int>()
  // One alert for 128 flows to one place, so the board never fills first.
  for number in 0..<AlertPolicy.capacity {
    #expect(
      hold.hold(number, as: flow(number), connection: connection(), at: start, newID: id(1))
        != .notHeld(.poolFull))
  }
  let extra = hold.hold(
    -1, as: flow(AlertPolicy.capacity), connection: connection(), at: start, newID: id(2))
  #expect(extra == .notHeld(.poolFull))
  #expect(hold.count == AlertPolicy.capacity)
  #expect(hold.alerts[0].alsoWaiting == 1)
}

@Test func aFullBoardHoldsNothing() {
  var hold = AlertHold<Int>()
  for number in 0..<AlertLimits.open {
    // Many programs, so no program's own limit applies.
    _ = hold.hold(
      number, as: flow(number),
      connection: connection(program: "apple/com.example.p\(number)"), at: start,
      newID: id(number + 1))
  }
  let extra = hold.hold(
    99, as: flow(99), connection: connection(program: "apple/com.example.extra"), at: start,
    newID: id(99))
  #expect(extra == .notHeld(.boardFull))
}

// MARK: Telling the service

@Test func theRegistryTellsOnlyWhatChanged() {
  var hold = AlertHold<Int>()
  var registry = AlertRegistry()
  _ = hold.hold(1, as: flow(1), connection: connection(), at: start, newID: id(1))
  let opened = registry.plan(for: hold.alerts)
  #expect(opened.register.map(\.id) == [id(1)] && opened.withdraw.isEmpty)
  #expect(opened.register[0].waiting == 1)
  #expect(registry.plan(for: hold.alerts).isEmpty)

  _ = hold.hold(2, as: flow(2), connection: connection(), at: start, newID: id(2))
  let joined = registry.plan(for: hold.alerts)
  #expect(joined.register.map(\.waiting) == [2])

  _ = hold.leave(flow(1), at: start)
  _ = hold.leave(flow(2), at: start.addingTimeInterval(30))
  let missed = registry.plan(for: hold.alerts)
  #expect(missed.register.map(\.status) == [.known(.missed)])

  _ = hold.answered(id(1))
  let gone = registry.plan(for: hold.alerts)
  #expect(gone.register.isEmpty && gone.withdraw == [id(1)])
  #expect(registry.plan(for: hold.alerts).isEmpty)
}

/// What the service lists says what the board knows and nothing the flow did not.
@Test func theAlertTheServiceListsIsMadeFromTheBoardsFacts() {
  var hold = AlertHold<Int>()
  let unsigned = ConnectionAttempt(
    process: ProcessIdentity(codeID: nil, path: "/tmp/tool"), owner: .me, remoteHostname: nil,
    remoteAddress: InternetAddress("192.0.2.7"), port: 53, protocol: .udp, direction: .outgoing)
  _ = hold.hold(1, as: flow(1), connection: unsigned, at: start, newID: id(1))
  let alert = ConnectionAlert(hold.alerts[0])
  #expect(alert.path == "/tmp/tool" && alert.codeID == nil)
  #expect(alert.address == InternetAddress("192.0.2.7") && alert.port == 53)
  #expect(alert.protocol == .udp && alert.issues == ["unsigned"])
  #expect(alert.kind == .known(.single) && alert.status == .known(.open))
  #expect(alert.connection.process == unsigned.process)
}
