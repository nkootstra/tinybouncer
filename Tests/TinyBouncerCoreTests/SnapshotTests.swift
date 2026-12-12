import Foundation
import Testing
import TinyBouncerCore

private let now = Date(timeIntervalSince1970: 1_790_000_000)
private let browsing = connection(host: "api.example.com", ip: "192.0.2.7")
private let denyAll = rule(action: .deny)
private let allowAll = rule(action: .allow)
private let askAll = rule(action: .ask)

struct SnapshotCase: Sendable, CustomTestStringConvertible {
  let name: String
  let rules: [Rule]
  let activeProfile: String?
  let mode: OperationMode
  let filter: FilterState
  let expected: Evaluation

  /// With no `winner`, the expected reason is `reason`; with one, it is that rule as the only
  /// match.
  init(
    _ name: String, _ rules: [Rule], activeProfile: String? = "Work",
    mode: OperationMode = .alert, filter: FilterState = .running,
    verdict: Evaluation.Verdict, winner: Rule? = nil, reason: Evaluation.Reason? = nil
  ) {
    self.name = name
    self.rules = rules
    self.activeProfile = activeProfile
    self.mode = mode
    self.filter = filter
    let reason = winner.map { .rule(.onlyMatch($0.entry)) } ?? reason ?? .noRule(mode)
    expected = Evaluation(verdict: verdict, reason: reason, generation: 7)
  }

  var testDescription: String { name }
}

private let expiringNow = rule(action: .deny, lifetime: .until(now))
private let expiringLater = rule(action: .deny, lifetime: .until(now + 1))
private let disabledDeny = rule(action: .deny, priority: .high, enabled: false)
private let workDeny = rule(action: .deny, profile: "Work")
private let homeDeny = rule(action: .deny, profile: "Home")

@Test(arguments: [
  SnapshotCase("a rule that expires now is left out", [expiringNow], verdict: .ask),
  SnapshotCase(
    "a rule that expires after now applies", [expiringLater], verdict: .deny,
    winner: expiringLater),
  SnapshotCase(
    "a pause that ends now counts as running", [denyAll], filter: .paused(until: now),
    verdict: .deny, winner: denyAll),
  SnapshotCase(
    "a pause that ends after now allows everything", [denyAll],
    filter: .paused(until: now + 1), verdict: .allow, reason: .filterPaused(until: now + 1)),
  SnapshotCase(
    "a filter that is off allows everything", [denyAll], filter: .off, verdict: .allow,
    reason: .filterOff),
  SnapshotCase("no rule in alert asks", [], mode: .alert, verdict: .ask),
  SnapshotCase("no rule in silent allow allows", [], mode: .silentAllow, verdict: .allow),
  SnapshotCase("no rule in silent deny denies", [], mode: .silentDeny, verdict: .deny),
  SnapshotCase("an ask rule in alert asks", [askAll], mode: .alert, verdict: .ask, winner: askAll),
  SnapshotCase(
    "an ask rule in silent allow allows", [askAll], mode: .silentAllow, verdict: .allow,
    winner: askAll),
  SnapshotCase(
    "an ask rule in silent deny denies", [askAll], mode: .silentDeny, verdict: .deny,
    winner: askAll),
  SnapshotCase(
    "an allow rule in silent deny allows", [allowAll], mode: .silentDeny, verdict: .allow,
    winner: allowAll),
  SnapshotCase(
    "a deny rule in silent allow denies", [denyAll], mode: .silentAllow, verdict: .deny,
    winner: denyAll),
  SnapshotCase(
    "a disabled rule takes no part", [disabledDeny, allowAll], verdict: .allow, winner: allowAll),
  SnapshotCase("a rule of another profile takes no part", [homeDeny], verdict: .ask),
  SnapshotCase(
    "a rule of the active profile takes part", [workDeny], verdict: .deny, winner: workDeny),
  SnapshotCase(
    "a profile's rule takes no part when no profile is active", [workDeny], activeProfile: nil,
    verdict: .ask),
  SnapshotCase(
    "a rule for every profile takes part when none is active", [denyAll], activeProfile: nil,
    verdict: .deny, winner: denyAll),
])
func snapshotBoundaries(_ test: SnapshotCase) {
  let snapshot = PolicySnapshot(
    rules: test.rules, activeProfile: test.activeProfile, mode: test.mode, filter: test.filter,
    generation: 7)
  #expect(snapshot.generation == 7)
  #expect(snapshot.evaluate(browsing, at: now) == test.expected)
}

/// One connection covered by rules that lose on different steps, and by rules that are not in
/// force for each reason, explained in full.
@Test func explanationNamesEveryRuleThatCoversTheConnection() {
  let winner = rule(remote: .domain("example.com"), action: .deny, priority: .high)
  let lowPriority = rule(remote: .host("api.example.com"), action: .allow)
  let broader = rule(remote: .any, action: .deny, priority: .high)
  let unrelated = rule(remote: .host("other.example.org"), action: .allow, priority: .high)
  let switchedOff = rule(remote: .host("api.example.com"), action: .allow, enabled: false)
  let home = rule(remote: .domain("example.com"), action: .allow, profile: "Home")
  let ended = rule(remote: .any, action: .allow, lifetime: .until(now))
  let snapshot = PolicySnapshot(
    rules: [lowPriority, ended, unrelated, broader, home, winner, switchedOff],
    activeProfile: "Work", mode: .alert, filter: .running, generation: 7)

  let explanation = snapshot.explain(browsing, at: now)

  #expect(explanation.evaluation == snapshot.evaluate(browsing, at: now))
  #expect(explanation.evaluation.verdict == .deny)
  #expect(
    explanation.evaluation.reason
      == .rule(.won(winner.entry, runnerUp: broader.entry, decidedBy: .remoteKind)))
  #expect(explanation.outranked.map(\.entry) == [broader.entry, lowPriority.entry])
  #expect(explanation.outranked.map(\.lostOn) == [.remoteKind, .priority])
  #expect(explanation.inactive.map(\.entry) == [switchedOff.entry, home.entry, ended.entry])
  #expect(explanation.inactive.map(\.reason) == [.disabled, .otherProfile, .expired])
}

@Test func explanationWithoutAWinningRule() {
  let switchedOff = rule(action: .deny, enabled: false)
  let byMode = PolicySnapshot(
    rules: [switchedOff], activeProfile: nil, mode: .silentAllow, filter: .running,
    generation: 1
  ).explain(browsing, at: now)
  #expect(byMode.evaluation.reason == .noRule(.silentAllow))
  #expect(byMode.outranked.isEmpty)
  #expect(byMode.inactive.map(\.entry) == [switchedOff.entry])

  // While the filter is off or paused no rule is consulted, so none is listed.
  for filter in [FilterState.off, .paused(until: now + 60)] {
    let explanation = PolicySnapshot(
      rules: [switchedOff, denyAll], activeProfile: nil, mode: .alert, filter: filter,
      generation: 1
    ).explain(browsing, at: now)
    #expect(explanation.evaluation.verdict == .allow)
    #expect(explanation.outranked.isEmpty)
    #expect(explanation.inactive.isEmpty)
  }
}

/// A snapshot says whether a rule in it names a process, so the filter knows when a verdict needs
/// no code identity. Rules left out of the decision do not count.
@Test(arguments: [
  ([Rule](), false),
  ([denyAll, rule(remote: .host("example.com"), action: .deny)], false),
  ([rule(process: .codeID(browserCodeID), action: .deny)], true),
  ([rule(process: .path(browserPath))], true),
  ([rule(via: .codeID(helperCodeID))], true),
  ([rule(process: .codeID(browserCodeID), enabled: false)], false),
  ([rule(process: .codeID(browserCodeID), profile: "Home")], false),
])
func aSnapshotSaysWhetherItNamesProcesses(rules: [Rule], expected: Bool) {
  let snapshot = PolicySnapshot(
    rules: rules, activeProfile: "Work", mode: .alert, filter: .running, generation: 0)
  #expect(snapshot.namesProcesses == expected)
}

/// A snapshot says whether it filters at a moment, as `evaluate` decides it: a pause that ends at
/// `now` has ended.
@Test(arguments: [
  (FilterState.running, true), (.off, false), (.paused(until: now + 1), false),
  (.paused(until: now), true),
])
func aSnapshotSaysWhetherItFilters(filter: FilterState, expected: Bool) {
  let snapshot = PolicySnapshot(
    rules: [denyAll], activeProfile: nil, mode: .alert, filter: filter, generation: 0)
  #expect(snapshot.filters(at: now) == expected)
  #expect((snapshot.evaluate(browsing, at: now).verdict == .deny) == expected)
}

/// A program the filter could not identify has no code ID and no path: rules that name a process
/// pass it by, whatever their action, and the rules for any process decide alone.
@Test func anUnidentifiedProgramIsDecidedByTheRulesForAnyProcess() {
  let unidentified = connection(host: "api.example.com", codeID: nil, path: nil)
  let browserAllowed = rule(process: .codeID(browserCodeID), action: .allow)
  let browserDenied = rule(process: .path(browserPath), action: .deny)
  let cases: [([Rule], Evaluation.Verdict)] = [
    // The browser's own exception cannot apply, so the broad deny holds.
    ([denyAll, browserAllowed], .deny),
    // The browser's own deny cannot apply either, so the broad allow holds.
    ([allowAll, browserDenied], .allow),
    // Only rules that name a process: the mode decides.
    ([browserAllowed, browserDenied], .ask),
  ]
  for (rules, verdict) in cases {
    let snapshot = PolicySnapshot(
      rules: rules, activeProfile: nil, mode: .alert, filter: .running, generation: 0)
    #expect(snapshot.evaluate(unidentified, at: now).verdict == verdict)
  }
}

/// `alertOnRisk` asks only about a risky program, with no rule and for an ask rule alike; a rule
/// that allows or denies decides as in any mode. The other modes ignore the risk.
private struct RiskCase: Sendable, CustomTestStringConvertible {
  let name: String
  let rules: [Rule]
  let mode: OperationMode
  let risky: Bool
  let verdict: Evaluation.Verdict
  var testDescription: String { name }
}

@Test(arguments: [
  RiskCase(name: "no rule, risky", rules: [], mode: .alertOnRisk, risky: true, verdict: .ask),
  RiskCase(name: "no rule, trusted", rules: [], mode: .alertOnRisk, risky: false, verdict: .allow),
  RiskCase(
    name: "ask rule, risky", rules: [askAll], mode: .alertOnRisk, risky: true, verdict: .ask),
  RiskCase(
    name: "ask rule, trusted", rules: [askAll], mode: .alertOnRisk, risky: false, verdict: .allow),
  RiskCase(
    name: "deny rule, trusted", rules: [denyAll], mode: .alertOnRisk, risky: false,
    verdict: .deny),
  RiskCase(
    name: "allow rule, risky", rules: [allowAll], mode: .alertOnRisk, risky: true,
    verdict: .allow),
  RiskCase(name: "alert ignores risk", rules: [], mode: .alert, risky: false, verdict: .ask),
  RiskCase(
    name: "silent allow ignores risk", rules: [], mode: .silentAllow, risky: true,
    verdict: .allow),
  RiskCase(
    name: "silent deny ignores risk", rules: [askAll], mode: .silentDeny, risky: true,
    verdict: .deny),
])
private func alertOnRiskAsksOnlyAboutRiskyPrograms(_ test: RiskCase) {
  var attempt = browsing
  attempt.isRisky = test.risky
  let snapshot = PolicySnapshot(
    rules: test.rules, activeProfile: nil, mode: test.mode, filter: .running, generation: 1)
  let evaluation = snapshot.evaluate(attempt, at: now)
  #expect(evaluation.verdict == test.verdict)
  #expect(snapshot.explain(attempt, at: now).evaluation == evaluation)
}

@Test(arguments: [(OperationMode.alertOnRisk, true), (.alert, false), (.silentAllow, false)])
func onlyAlertOnRiskReadsProgramRisk(mode: OperationMode, expected: Bool) {
  let snapshot = PolicySnapshot(
    rules: [], activeProfile: nil, mode: mode, filter: .running, generation: 0)
  #expect(snapshot.readsProgramRisk == expected)
}

/// Risk is a fact about the program, not part of what is encoded or matched on.
@Test func riskIsNotEncoded() throws {
  var attempt = browsing
  attempt.isRisky = true
  let json = try JSONEncoder().encode(attempt)
  #expect(!String(decoding: json, as: UTF8.self).contains("isRisky"))
  #expect(try JSONDecoder().decode(ConnectionAttempt.self, from: json).isRisky == false)
}
