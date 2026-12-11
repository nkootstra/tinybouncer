import ExtensionLogic
import Foundation
import Testing
import TinyBouncerCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func code(_ text: String) -> ProcessIdentity {
  ProcessIdentity(codeID: CodeID(text), path: nil)
}

private func connection(
  _ process: ProcessIdentity = code("apple/com.example.app"), host: String? = "a.example.com",
  address: String? = nil, port: UInt16 = 443, protocol: NetworkProtocol = .tcp
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: process, owner: .me, remoteHostname: host,
    remoteAddress: address.flatMap { InternetAddress($0) }, port: port, protocol: `protocol`,
    direction: .outgoing)
}

private func id(_ number: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", number))!
}

/// Flows to one key share one alert, whatever they are held under; the hostname's case and a
/// trailing dot do not make a second alert.
@Test func flowsWithTheSameKeyJoinOneAlert() {
  var board = AlertBoard<Int>()
  let first = board.arrive(1, as: connection(), at: start, newID: id(1))
  let second = board.arrive(
    2, as: connection(host: "A.Example.com."), at: start, newID: id(2))
  #expect(first == .opened(id(1), summary: false))
  #expect(second == .joined(id(1)))
  #expect(board.alerts.count == 1)
  #expect(board.alerts[0].waiting == [1, 2])
}

/// Each part of the key separates alerts: program, host or address, port and protocol.
@Test func eachPartOfTheKeySeparatesAlerts() {
  let other = code("apple/com.example.other")
  let variants: [ConnectionAttempt] = [
    connection(), connection(other), connection(host: "b.example.com"), connection(port: 80),
    connection(protocol: .udp), connection(host: nil, address: "192.0.2.1"),
    connection(host: nil, address: "192.0.2.2"),
    connection(ProcessIdentity(codeID: nil, path: "/tmp/tool")),
    connection(ProcessIdentity(codeID: nil, path: "/tmp/other")),
  ]
  for variant in variants.dropFirst() {
    var board = AlertBoard<Int>()
    _ = board.arrive(1, as: connection(), at: start, newID: id(1))
    let arrival = board.arrive(2, as: variant, at: start.addingTimeInterval(60), newID: id(2))
    #expect(arrival == .opened(id(2), summary: false))
  }
}

/// A program gets three alerts; the fourth place, and every later one, joins one summary.
@Test func aProgramPastThreeAlertsGetsOneSummary() {
  var board = AlertBoard<Int>()
  var arrivals: [AlertArrival] = []
  for number in 1...6 {
    arrivals.append(
      board.arrive(
        number, as: connection(host: "h\(number).example.com"),
        at: start.addingTimeInterval(Double(number) * 60), newID: id(number)))
  }
  #expect(
    arrivals == [
      .opened(id(1), summary: false), .opened(id(2), summary: false),
      .opened(id(3), summary: false), .opened(id(4), summary: true), .joined(id(4)),
      .joined(id(4)),
    ])
  let summary = board.alerts.first { $0.id == id(4) }
  #expect(summary?.kind == .summary && summary?.places == 3 && summary?.waiting == [4, 5, 6])
  // A place that joined the summary joins it again.
  #expect(
    board.arrive(7, as: connection(host: "h5.example.com"), at: start, newID: id(7))
      == .joined(id(4)))
  #expect(board.alerts.first { $0.id == id(4) }?.places == 3)
}

/// Another program's alerts are not counted against this one.
@Test func theLimitIsPerProgram() {
  var board = AlertBoard<Int>()
  for number in 1...3 {
    _ = board.arrive(
      number, as: connection(host: "h\(number).example.com"),
      at: start.addingTimeInterval(Double(number) * 60), newID: id(number))
  }
  let other = board.arrive(
    4, as: connection(code("apple/com.example.other")), at: start.addingTimeInterval(300),
    newID: id(4))
  #expect(other == .opened(id(4), summary: false))
}

/// Three new prompts per ten seconds; the fourth goes to a summary even for a quiet program,
/// and the window moves on with time.
@Test func newPromptsAreRateLimited() {
  var board = AlertBoard<Int>()
  var arrivals: [AlertArrival] = []
  for number in 1...4 {
    let process = code("apple/com.example.p\(number)")
    arrivals.append(
      board.arrive(
        number, as: connection(process), at: start.addingTimeInterval(Double(number)),
        newID: id(number)))
  }
  #expect(arrivals.last == .opened(id(4), summary: true))
  let later = board.arrive(
    5, as: connection(code("apple/com.example.p5")), at: start.addingTimeInterval(60),
    newID: id(5))
  #expect(later == .opened(id(5), summary: false))
}

/// No more than twenty alerts are open; a flow beyond that is not held and is counted.
@Test func nothingOpensBeyondTwentyAlerts() {
  var board = AlertBoard<Int>()
  for number in 1...AlertLimits.open {
    let arrival = board.arrive(
      number, as: connection(code("apple/com.example.p\(number)")),
      at: start.addingTimeInterval(Double(number) * 60), newID: id(number))
    #expect(arrival.holds)
  }
  let beyond = board.arrive(
    99, as: connection(code("apple/com.example.extra")), at: start.addingTimeInterval(9999),
    newID: id(99))
  let joining = board.arrive(
    100, as: connection(code("apple/com.example.p1")), at: start, newID: id(100))
  #expect(beyond == .full && !beyond.holds)
  #expect(joining == .joined(id(1)))
  #expect(board.unprompted == 1 && board.openCount == AlertLimits.open)
}

/// An alert whose last held flow left unanswered is missed, listed, and its place remembered for
/// ten minutes: a retry is not held; after that it asks again.
@Test func aMissedAlertIsRememberedForTenMinutes() {
  var board = AlertBoard<Int>()
  _ = board.arrive(1, as: connection(), at: start, newID: id(1))
  _ = board.arrive(2, as: connection(), at: start, newID: id(1))
  board.flowLeft(1, at: start.addingTimeInterval(30))
  #expect(board.alerts[0].status == .open)
  board.flowLeft(2, at: start.addingTimeInterval(31))
  #expect(board.alerts[0].status == .missed(since: start.addingTimeInterval(31)))
  #expect(board.openCount == 0)

  let retry = board.arrive(3, as: connection(), at: start.addingTimeInterval(100), newID: id(2))
  #expect(retry == .remembered && !retry.holds)
  #expect(board.alerts[0].missedFlows == 1)

  let after = board.arrive(
    4, as: connection(), at: start.addingTimeInterval(31 + AlertLimits.missedMemory),
    newID: id(3))
  #expect(after == .opened(id(3), summary: false))
  #expect(board.alerts.map(\.id) == [id(3)])
}

/// A flow that could not be held is let through and counted as also waiting.
@Test func aFlowThatCouldNotBeHeldIsAlsoWaiting() {
  var board = AlertBoard<Int>()
  _ = board.arrive(1, as: connection(), at: start, newID: id(1))
  _ = board.arrive(2, as: connection(), at: start, newID: id(1))
  board.flowNotHeld(2, by: id(1))
  #expect(board.alerts[0].alsoWaiting == 1 && board.alerts[0].waiting == [1])
  #expect(board.alerts[0].status == .open)
}

/// An answer hands back each held flow once, and a second answer finds nothing.
@Test func anAnswerTakesTheHeldFlowsOnce() {
  var board = AlertBoard<Int>()
  _ = board.arrive(1, as: connection(), at: start, newID: id(1))
  _ = board.arrive(2, as: connection(), at: start, newID: id(1))
  let first = board.answer(id(1))
  let second = board.answer(id(1))
  #expect(first?.sorted() == [1, 2] && second == nil)
  #expect(board.alerts.isEmpty)
  // A flow that left after the answer belongs to no alert.
  board.flowLeft(1, at: start)
  #expect(board.alerts.isEmpty)
}

/// Missed alerts are kept for the person up to a limit, oldest dropped first.
@Test func missedAlertsAreCapped() {
  var board = AlertBoard<Int>()
  for number in 1...(AlertLimits.missedKept + 5) {
    let now = start.addingTimeInterval(Double(number) * 60)
    let process = code("apple/com.example.p\(number)")
    _ = board.arrive(number, as: connection(process), at: now, newID: id(number))
    board.flowLeft(number, at: now)
  }
  #expect(board.alerts.count == AlertLimits.missedKept)
  #expect(board.alerts.first?.id == id(6))
}

/// Stopping hands back every held flow, empties the board and opens nothing afterwards.
@Test func stoppingTakesEveryFlow() {
  var board = AlertBoard<Int>()
  _ = board.arrive(1, as: connection(), at: start, newID: id(1))
  _ = board.arrive(2, as: connection(host: "b.example.com"), at: start, newID: id(2))
  #expect(board.stop().sorted() == [1, 2])
  #expect(board.alerts.isEmpty)
  #expect(board.arrive(3, as: connection(), at: start, newID: id(3)) == .full)
}

/// The revision moves on every change a reader of the list would see, and on nothing else.
@Test func theRevisionMovesWithTheList() {
  var board = AlertBoard<Int>()
  let before = board.revision
  _ = board.arrive(1, as: connection(), at: start, newID: id(1))
  let opened = board.revision
  _ = board.arrive(2, as: connection(), at: start, newID: id(1))
  let joined = board.revision
  _ = board.answer(id(9))
  #expect(before < opened && opened < joined && board.revision == joined)
}
