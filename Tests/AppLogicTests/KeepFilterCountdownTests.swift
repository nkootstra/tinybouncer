import AppLogic
import Testing

/// A clock reading the test sets by hand.
struct TestInstant: InstantProtocol {
  var offset: Duration

  static func seconds(_ seconds: Double) -> TestInstant {
    TestInstant(offset: .milliseconds(Int64(seconds * 1000)))
  }

  func advanced(by duration: Duration) -> TestInstant {
    TestInstant(offset: offset + duration)
  }

  func duration(to other: TestInstant) -> Duration {
    other.offset - offset
  }

  static func < (lhs: TestInstant, rhs: TestInstant) -> Bool {
    lhs.offset < rhs.offset
  }
}

typealias Countdown = KeepFilterCountdown<TestInstant>

private func started(at seconds: Double = 0) -> Countdown {
  var countdown = Countdown()
  countdown.filterSaved(at: .seconds(seconds))
  return countdown
}

@Test func theWindowIsSixtySeconds() {
  #expect(Countdown.window == .seconds(60))
}

@Test func clickingKeepInTimeKeepsTheFilter() {
  var countdown = started()
  #expect(countdown.keep(at: .seconds(59.9)) == nil)
  #expect(countdown.phase == .kept)
  #expect(!countdown.awaitsConfirmation)
  // A kept filter is never removed by the countdown afterwards.
  #expect(countdown.tick(at: .seconds(1000)) == nil)
  #expect(countdown.appWillQuit() == nil)
}

@Test func notClickingRemovesTheFilterExactlyOnce() {
  var countdown = started()
  #expect(countdown.tick(at: .seconds(30)) == nil)
  #expect(countdown.tick(at: .seconds(59.999)) == nil)
  #expect(countdown.tick(at: .seconds(60)) == .removeFilter)
  #expect(countdown.phase == .removing)
  #expect(countdown.awaitsConfirmation)
  #expect(countdown.tick(at: .seconds(61)) == nil)
  #expect(countdown.keep(at: .seconds(61)) == nil)
  #expect(countdown.appWillQuit() == nil)
  #expect(countdown.phase == .removing)
}

/// A click that arrives after the deadline, before a tick noticed it, is too late.
@Test(arguments: [60.0, 75.0, 3600.0])
func clickingKeepTooLateRemovesTheFilter(at seconds: Double) {
  var countdown = started()
  #expect(countdown.keep(at: .seconds(seconds)) == .removeFilter)
  #expect(countdown.phase == .removing)
  #expect(countdown.tick(at: .seconds(seconds + 1)) == nil)
}

@Test func quittingWhileCountingRemovesTheFilter() {
  var countdown = started()
  #expect(countdown.appWillQuit() == .removeFilter)
  #expect(countdown.appWillQuit() == nil)
  #expect(countdown.tick(at: .seconds(60)) == nil)
}

@Test func quittingWithoutACountdownDoesNothing() {
  var countdown = Countdown()
  #expect(countdown.appWillQuit() == nil)
  #expect(countdown.tick(at: .seconds(1000)) == nil)
  #expect(countdown.keep(at: .seconds(1)) == nil)
  #expect(countdown.phase == .idle)
}

@Test func anUnconfirmedFilterFromTheLastRunIsRemovedAtLaunch() {
  var countdown = Countdown()
  #expect(countdown.launched(unconfirmedFromLastRun: true) == .removeFilter)
  #expect(countdown.awaitsConfirmation)
  countdown.filterRemoved()
  #expect(countdown.phase == .idle)
  #expect(!countdown.awaitsConfirmation)

  var clean = Countdown()
  #expect(clean.launched(unconfirmedFromLastRun: false) == nil)
  #expect(clean.phase == .idle)
}

/// "Remove filter" during the countdown ends it; nothing is asked for later.
@Test func removingByHandEndsTheCountdown() {
  var countdown = started()
  countdown.filterRemoved()
  #expect(!countdown.awaitsConfirmation)
  #expect(countdown.tick(at: .seconds(60)) == nil)
  #expect(countdown.appWillQuit() == nil)
}

/// Saving again, such as after a second install, starts a fresh minute.
@Test func savingAgainRestartsTheCountdown() {
  var countdown = started(at: 0)
  _ = countdown.keep(at: .seconds(5))
  countdown.filterSaved(at: .seconds(100))
  #expect(countdown.awaitsConfirmation)
  #expect(countdown.tick(at: .seconds(159)) == nil)
  #expect(countdown.tick(at: .seconds(160)) == .removeFilter)
}

@Test(arguments: [(0.0, 60), (0.5, 60), (1.0, 59), (59.5, 1), (60.0, 0), (90.0, 0)])
func secondsLeftRoundsUp(elapsed: Double, left: Int) {
  #expect(started().secondsLeft(at: .seconds(elapsed)) == left)
}

@Test func secondsLeftIsNilWhenNotCounting() {
  #expect(Countdown().secondsLeft(at: .seconds(0)) == nil)
}

@Test(arguments: [
  ("short", 10, "short"),
  ("exactly 10", 10, "exactly 10"),
  ("eleven char", 10, "eleven ch…"),
  ("", 10, ""),
])
func statusTextIsCapped(text: String, limit: Int, shown: String) {
  #expect(StatusText.capped(text, limit: limit) == shown)
}

@Test func statusTextHasADefaultCap() {
  let long = String(repeating: "x", count: 10_000)
  #expect(StatusText.capped(long).count == StatusText.limit)
}
