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
