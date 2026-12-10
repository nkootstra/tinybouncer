import AppLogic
import Testing

private let r = NetworkCheck.Outcome.reached
private let u = NetworkCheck.Outcome.unreached

/// Before, after, the rise in flows the filter saw, seconds left, and the verdict.
private let decisions:
  [([NetworkCheck.Outcome], [NetworkCheck.Outcome], Int?, Int?, NetworkCheck.Verdict)] = [
    // All through before and after, and the filter saw them.
    ([r, r, r], [r, r, r], 3, 55, .keep),
    ([r, r, r], [r, r, r], 40, 55, .keep),
    // Two of the three are enough; one is never.
    ([r, r, r], [r, r, u], 2, 55, .keep),
    ([r, r, r], [r, u, u], 1, 55, .fallBack(.tooFewReached)),
    // Only probes reached before count: one down beforehand does not count for the filter.
    ([r, r, u], [r, r, u], 2, 55, .keep),
    ([r, r, u], [r, u, r], 2, 55, .fallBack(.tooFewReached)),
    // Through, but no evidence the filter was in the path: never kept.
    ([r, r, r], [r, r, r], nil, 55, .fallBack(.notSeenByFilter)),
    ([r, r, r], [r, r, r], 0, 55, .fallBack(.notSeenByFilter)),
    ([r, r, r], [r, r, r], 2, 55, .fallBack(.notSeenByFilter)),
    // Broken: everything that got through before fails, whatever the filter reports.
    ([r, r, r], [u, u, u], nil, 55, .remove),
    ([r, r, r], [u, u, u], 3, 55, .remove),
    ([r, r, u], [u, u, r], 1, 55, .remove),
    // Offline, or nearly, before the filter: undecided, never a failure.
    ([u, u, u], [u, u, u], 0, 55, .fallBack(.offlineBefore)),
    ([r, u, u], [r, u, u], 1, 55, .fallBack(.offlineBefore)),
    ([r, u, u], [u, u, u], 0, 55, .fallBack(.offlineBefore)),
    // Too late, or no countdown: left to the person.
    ([r, r, r], [r, r, r], 3, 4, .fallBack(.tooLate)),
    ([r, r, r], [u, u, u], 3, 0, .fallBack(.tooLate)),
    ([r, r, r], [r, r, r], 3, nil, .fallBack(.tooLate)),
    ([r, r, r], [r, r, r], 3, 5, .keep),
    // Outcomes that do not match the probes decide nothing.
    ([r, r], [r, r], 3, 55, .fallBack(.tooLate)),
    ([r, r, r], [r, r, r, r], 3, 55, .fallBack(.tooLate)),
  ]

@Test(arguments: decisions)
func theCheckKeepsOnlyWhenEnoughGetThroughTheFilter(
  baseline: [NetworkCheck.Outcome], after: [NetworkCheck.Outcome], filterSaw: Int?,
  secondsLeft: Int?, verdict: NetworkCheck.Verdict
) {
  #expect(
    NetworkCheck.decide(
      baseline: baseline, after: after, filterSaw: filterSaw, secondsLeft: secondsLeft)
      == verdict)
}

/// Whatever the outcomes and the filter's count, a keep needs at least two hosts reached both
/// before and after, and the filter to have seen at least as many flows.
@Test func noKeepRestsOnASingleHostOrOnNoEvidence() {
  // Each of the six bits is one outcome: three before, three after.
  for bits in 0..<64 {
    let outcomes = (0..<6).map { bits & (1 << $0) == 0 ? u : r }
    let baseline = Array(outcomes[0..<3])
    let after = Array(outcomes[3..<6])
    for filterSaw in [nil, 0, 1, 2, 3, 10] as [Int?] {
      guard
        NetworkCheck.decide(
          baseline: baseline, after: after, filterSaw: filterSaw, secondsLeft: 30) == .keep
      else { continue }
      let both = (0..<3).filter { baseline[$0] == .reached && after[$0] == .reached }
      #expect(both.count >= 2)
      #expect((filterSaw ?? 0) >= both.count)
    }
  }
}

@Test(arguments: [
  (Int?.some(10), Int?.some(13), Int?.some(3)),
  (10, 10, 0),
  // The extension restarted between the two: its count went back.
  (10, 2, nil),
  (nil, 13, nil),
  (10, nil, nil),
])
func theFilterSawTheRiseInItsCount(before: Int?, after: Int?, saw: Int?) {
  #expect(NetworkCheck.filterSaw(before: before, after: after) == saw)
}

@Test func theProbesAreHTTPSAndNeverTheFilteredHost() {
  #expect(NetworkCheck.probes.count >= NetworkCheck.minimumReached + 1)
  #expect(NetworkCheck.hostNames.count == NetworkCheck.probes.count)
  for (probe, host) in zip(NetworkCheck.probes, NetworkCheck.hostNames) {
    #expect(probe.hasPrefix("https://\(host)/"))
    #expect(!host.hasSuffix("example.com"))
  }
}

@Test func theWindowSaysWhatIsChecked() {
  #expect(NetworkCheck.Phase.idle.sentence == nil)
  #expect(NetworkCheck.Phase.checking.sentence?.contains("www.apple.com") == true)
  #expect(
    NetworkCheck.Phase.decided(.fallBack(.offlineBefore)).sentence?.contains("Keep Filter") == true)
}

@Test func aBrokenNetworkRemovesTheFilterBeforeTheDeadline() {
  var countdown = KeepFilterCountdown<ContinuousClock.Instant>()
  #expect(countdown.networkBroken() == nil)
  countdown.filterSaved(at: .now)
  #expect(countdown.networkBroken() == .removeFilter)
  #expect(countdown.phase == .removing)
  #expect(countdown.networkBroken() == nil)
}
