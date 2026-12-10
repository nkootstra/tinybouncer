import AppLogic
import Testing

/// While connected the app asks every 15 seconds; while not, it waits twice as long after each
/// failed read, up to two minutes; a copy that can never connect stops; a reached extension
/// brings the interval back.
@Test(arguments: [
  ([ConnectionState.connected, .connected], [15, 15] as [Int?]),
  ([.checking], [15]),
  ([.notReached, .notReached, .notReached, .notReached, .notReached], [30, 60, 120, 120, 120]),
  ([.refused, .otherRelease, .connected, .notReached], [30, 60, 15, 30]),
  ([.notThisBuild], [nil]),
])
func theWaitFollowsTheConnection(states: [ConnectionState], seconds: [Int?]) {
  var schedule = PollingSchedule()
  let waits = states.map { schedule.next(after: $0) }
  #expect(waits == seconds.map { $0.map { Duration.seconds($0) } })
}

/// A person looking starts the back-off over.
@Test func lookingStartsTheBackOffOver() {
  var schedule = PollingSchedule()
  _ = schedule.next(after: .notReached)
  _ = schedule.next(after: .notReached)
  schedule.reset()
  #expect(schedule.next(after: .notReached) == .seconds(30))
}
