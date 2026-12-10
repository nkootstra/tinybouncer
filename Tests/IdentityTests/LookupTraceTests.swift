import Identity
import Testing

@Test func traceSumsAStepTakenSeveralTimesInARow() {
  var trace = LookupTrace()
  trace.record(.guest, microseconds: 10)
  trace.record(.anchor, microseconds: 3)
  trace.record(.anchor, microseconds: 4)
  trace.record(.onDisk, microseconds: -5)
  #expect(
    trace.timings == [
      .init(step: .guest, microseconds: 10), .init(step: .anchor, microseconds: 7),
      .init(step: .onDisk, microseconds: 0),
    ])
  #expect(trace.stop == nil)
  #expect(
    LookupTrace(timings: [.init(step: .info, microseconds: 1), .init(step: .info, microseconds: 2)])
      .timings == [.init(step: .info, microseconds: 3)])
}

@Test func stepNamesAreStable() {
  #expect(LookupStep.allCases.map(\.rawValue) == ["guest", "validity", "info", "anchor", "onDisk"])
}
