import ExtensionLogic
import Foundation
import Testing

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func id(_ number: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", number))!
}

@Test func theAppIsNotConnectedUntilItWaits() {
  var waits = AlertWaits()
  #expect(!waits.isAppConnected(at: start))
  _ = waits.wait(since: -1, id: id(1), at: start)
  #expect(waits.isAppConnected(at: start.addingTimeInterval(1)))
}

@Test func aWaitNamingAnotherRevisionIsAnsweredAtOnce() {
  var waits = AlertWaits()
  // The app's first wait names no revision; one from before the extension started again names a
  // higher one. Both hear the current revision and list again.
  #expect(waits.wait(since: -1, id: id(1), at: start) == .answerNow(0))
  #expect(waits.wait(since: 7, id: id(2), at: start) == .answerNow(0))
  #expect(waits.parkedCount == 0)
  #expect(waits.wait(since: 0, id: id(3), at: start) == .parked(evicted: nil))
  #expect(waits.parkedCount == 1)
}

@Test func aChangeAnswersEveryParkedWaitOnce() {
  var waits = AlertWaits()
  _ = waits.wait(since: 0, id: id(1), at: start)
  _ = waits.wait(since: 0, id: id(2), at: start)
  let first = waits.changed(at: start)
  let second = waits.changed(at: start)
  #expect(first.revision == 1 && first.release == [id(1), id(2)])
  #expect(second.revision == 2 && second.release.isEmpty)
  // Neither is answered again by its own end.
  #expect(waits.end(id(1), at: start, stillThere: true) == nil)
  #expect(waits.wait(since: 1, id: id(3), at: start) == .answerNow(2))
}

@Test func aWaitThatEndsIsAnsweredOnceWithTheRevision() {
  var waits = AlertWaits()
  _ = waits.wait(since: 0, id: id(1), at: start)
  #expect(waits.end(id(1), at: start.addingTimeInterval(25), stillThere: true) == 0)
  #expect(waits.end(id(1), at: start.addingTimeInterval(25), stillThere: true) == nil)
}

@Test func theAppStaysConnectedForTheGraceAfterAWaitEnds() {
  var waits = AlertWaits()
  _ = waits.wait(since: 0, id: id(1), at: start)
  _ = waits.end(id(1), at: start.addingTimeInterval(25), stillThere: true)
  #expect(waits.isAppConnected(at: start.addingTimeInterval(25 + AlertWaits.grace - 1)))
  #expect(!waits.isAppConnected(at: start.addingTimeInterval(25 + AlertWaits.grace + 1)))
}

@Test func aConnectionThatEndsForgetsTheAppAtOnce() {
  var waits = AlertWaits()
  _ = waits.wait(since: 0, id: id(1), at: start)
  _ = waits.end(id(1), at: start.addingTimeInterval(2), stillThere: false)
  #expect(!waits.isAppConnected(at: start.addingTimeInterval(2)))
}

@Test func anotherParkedWaitKeepsTheAppConnectedWhenOneConnectionEnds() {
  var waits = AlertWaits()
  _ = waits.wait(since: 0, id: id(1), at: start)
  _ = waits.wait(since: 0, id: id(2), at: start)
  _ = waits.end(id(1), at: start, stillThere: false)
  #expect(waits.isAppConnected(at: start.addingTimeInterval(100)))
}

@Test func aNewWaitPushesTheOldestOutBeyondTheLimit() {
  var waits = AlertWaits()
  for number in 1...AlertWaits.maximumParked {
    #expect(waits.wait(since: 0, id: id(number), at: start) == .parked(evicted: nil))
  }
  let pushed = waits.wait(since: 0, id: id(99), at: start)
  #expect(pushed == .parked(evicted: id(1)))
  #expect(waits.parkedCount == AlertWaits.maximumParked)
  // The one pushed out is answered by the caller, so its own end finds nothing.
  #expect(waits.end(id(1), at: start, stillThere: true) == nil)
}

@Test func aWaitIsShorterThanTheTimeTheCallerWouldGiveUp() {
  #expect(AlertWaits.longest < .seconds(30))
  #expect(AlertWaits.grace < TimeInterval(AlertPolicy.udpWait.components.seconds) * 2)
}
