import AppLogic
import Testing

private let r = NetworkCheck.Outcome.reached
private let u = NetworkCheck.Outcome.unreached
private let i = NetworkCheck.Outcome.inconclusive

private func round(_ outcomes: [NetworkCheck.Outcome], saw: Int? = 3) -> NetworkCheck.Round {
  NetworkCheck.Round(outcomes, filterSaw: saw)
}

private let allFail = round([u, u, u], saw: 0)

/// Baseline, rounds so far, seconds left, and the verdict.
private let decisions:
  [([NetworkCheck.Outcome], [NetworkCheck.Round], Int?, NetworkCheck.Verdict)] = [
    // Through in the first round, seen by the filter: kept at once.
    ([r, r, r], [round([r, r, r])], 55, .keep),
    ([r, r, r], [round([r, r, u], saw: 2)], 55, .keep),
    // The brief drop while the filter starts: failed rounds, then one through.
    ([r, r, r], [allFail, allFail, round([r, r, r])], 40, .keep),
    // Not yet decided: another round.
    ([r, r, r], [allFail], 55, .probeAgain),
    ([r, r, r], [allFail, allFail], 50, .probeAgain),
    ([r, r, r], [round([r, u, u], saw: 1)], 55, .probeAgain),
    // Every round fails for every host that answered before: removed.
    ([r, r, r], [allFail, allFail, allFail], 40, .remove),
    ([r, r, u], [round([u, u, r]), round([u, u, r]), round([u, u, i])], 40, .remove),
    // One host is never enough, either way.
    (
      [r, r, r], [round([r, u, u]), round([r, u, u]), round([r, u, u])], 40,
      .fallBack(.tooFewReached)
    ),
    ([r, r, r], [allFail, allFail, round([r, u, u])], 40, .fallBack(.tooFewReached)),
    // Failures that say nothing about connectivity are not a broken network.
    ([r, r, r], [allFail, allFail, round([i, u, u])], 40, .fallBack(.tooFewReached)),
    // Through, but no evidence the filter was in the path: never kept.
    (
      [r, r, r],
      [round([r, r, r], saw: nil), round([r, r, r], saw: 0), round([r, r, r], saw: 2)], 40,
      .fallBack(.notSeenByFilter)
    ),
    // Offline, or nearly, before the filter: undecided, never a failure.
    ([u, u, u], [allFail], 55, .fallBack(.offlineBefore)),
    ([r, i, u], [round([r, u, u])], 55, .fallBack(.offlineBefore)),
    // Too late, or no countdown: left to the person.
    ([r, r, r], [round([r, r, r])], 4, .fallBack(.tooLate)),
    ([r, r, r], [allFail, allFail, allFail], 0, .fallBack(.tooLate)),
    ([r, r, r], [round([r, r, r])], nil, .fallBack(.tooLate)),
    ([r, r, r], [round([r, r, r])], 5, .keep),
    // Outcomes that do not match the probes decide nothing.
    ([r, r], [round([r, r])], 55, .fallBack(.tooLate)),
    ([r, r, r], [round([r, r, r, r])], 55, .fallBack(.tooLate)),
  ]

@Test(arguments: decisions)
func theCheckDecidesFromTheRounds(
  baseline: [NetworkCheck.Outcome], rounds: [NetworkCheck.Round], secondsLeft: Int?,
  verdict: NetworkCheck.Verdict
) {
  #expect(
    NetworkCheck.decide(baseline: baseline, rounds: rounds, secondsLeft: secondsLeft) == verdict)
}

/// Whatever one round's outcomes and the filter's count, a keep needs two hosts reached both
/// before and in that round, and the filter to have seen at least as many flows; a removal needs
/// every round over.
@Test func noKeepOrRemovalRestsOnThinEvidence() {
  let outcomes: [NetworkCheck.Outcome] = [r, u, i]
  for code in 0..<729 {
    // Six base-3 digits: three outcomes before, three in the round.
    var rest = code
    var six: [NetworkCheck.Outcome] = []
    for _ in 0..<6 {
      six.append(outcomes[rest % 3])
      rest /= 3
    }
    let baseline = Array(six[0..<3])
    let after = Array(six[3..<6])
    for saw in [nil, 0, 1, 2, 3, 10] as [Int?] {
      let verdict = NetworkCheck.decide(
        baseline: baseline, rounds: [round(after, saw: saw)], secondsLeft: 30)
      #expect(verdict != .remove, "one round never removes")
      guard verdict == .keep else { continue }
      let both = (0..<3).filter { baseline[$0] == .reached && after[$0] == .reached }
      #expect(both.count >= 2)
      #expect((saw ?? 0) >= both.count)
    }
  }
}

@Test(arguments: [
  (-1001, NetworkCheck.Outcome.unreached),
  (-1003, .unreached),
  (-1004, .unreached),
  (-1005, .unreached),
  (-1006, .unreached),
  (-1009, .unreached),
  (-1020, .unreached),
  // TLS, a cancelled request, a bad answer: nothing about the filter.
  (-1200, .inconclusive),
  (-999, .inconclusive),
  (-1011, .inconclusive),
])
func onlyConnectivityErrorsCountAsUnreached(code: Int, outcome: NetworkCheck.Outcome) {
  #expect(NetworkCheck.Outcome(urlErrorCode: code) == outcome)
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

@Test func theWindowSaysWhatIsCheckedAndWhatHappened() {
  #expect(NetworkCheck.Phase.idle.sentence == nil)
  #expect(NetworkCheck.Phase.checking(round: 2).sentence?.contains("round 2 of 3") == true)
  let removed = NetworkCheck.Phase.decided(.remove).sentence
  #expect(removed?.contains("stopped working with the filter on") == true)
  #expect(removed?.contains("was removed") == true)
  #expect(removed?.contains("Install Filter") == true)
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
