import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = TestClock.start
private let appCodeID = "ABCDE12345/com.example.app"

private func storedRule(
  _ number: Int, action: RuleAction, remote: RemoteMatch, priority: RulePriority = .normal,
  revision: Int = 1, lifetime: RuleLifetime = .forever, profile: String? = nil,
  enabled: Bool = true
) -> Rule {
  var definition = sampleDefinition(action: action, remote: remote)
  definition.priority = priority
  return Rule(
    id: TestIDs.id(number), revision: revision, definition: definition, lifetime: lifetime,
    profile: profile, enabled: enabled, origin: .user, createdBy: "person", createdAt: start)
}

/// The example app reaching api.example.com on 443, as `sampleDefinition` rules describe it.
private let toAPI = DescribedConnection(codeID: appCodeID, hostname: "api.example.com", port: 443)

private let denyDomain = storedRule(
  1, action: .deny, remote: .domain("example.com"), priority: .high, revision: 3)
private let allowHost = storedRule(2, action: .allow, remote: .host("api.example.com"))
private let switchedOff = storedRule(
  3, action: .allow, remote: .host("api.example.com"), priority: .high, enabled: false)
private let ended = storedRule(
  4, action: .allow, remote: .domain("api.example.com"), lifetime: .until(start - 60))
private let elsewhere = storedRule(5, action: .allow, remote: .host("other.example.org"))

/// The answer names the deciding rule with its revision, the rules that lost with the step each
/// lost on, and the rules that would cover the connection but are not in force.
@Test func explainsWithThePolicyInForce() async throws {
  let service = ServiceUnderTest(rules: [allowHost, ended, elsewhere, switchedOff, denyDomain])
  #expect(
    try await service.send(.explainVerdict(connection: toAPI), as: .reader)
      == .success(
        .explanation(
          VerdictExplanation(
            verdict: .known(.deny), decidedBy: .known(.rule),
            rule: ExplainedRule(id: denyDomain.id, revision: 3, action: .deny),
            mode: .known(.alert), filter: .known(.running),
            outranked: [
              ExplainedRule(
                id: allowHost.id, revision: 1, action: .allow, lostOn: .known(.priority))
            ],
            inactive: [
              ExplainedRule(
                id: switchedOff.id, revision: 1, action: .allow,
                inactiveBecause: .known(.disabled)),
              ExplainedRule(
                id: ended.id, revision: 1, action: .allow, inactiveBecause: .known(.expired)),
            ]))))
}

/// The verdict is what the filter would give, mode and filter included: an ask rule in a silent
/// mode gets the mode's verdict, no rule gets the mode's, and a pause allows everything.
@Test(arguments: [
  (
    [storedRule(1, action: .ask, remote: .any)], OperationMode.silentDeny, FilterState.running,
    Evaluation.Verdict.deny, VerdictSource.rule
  ),
  ([elsewhere], .silentAllow, .running, .allow, .mode),
  ([denyDomain], .alert, .paused(until: start.wholeSeconds + 600), .allow, .filter),
  ([denyDomain], .alert, .off, .allow, .filter),
])
func theVerdictIsTheFiltersOwn(
  rules: [Rule], mode: OperationMode, filter: FilterState, verdict: Evaluation.Verdict,
  source: VerdictSource
) async throws {
  let service = ServiceUnderTest(rules: rules, mode: mode, filter: filter)
  guard
    case .success(.explanation(let explanation)) = try await service.send(
      .explainVerdict(connection: toAPI), as: .reader)
  else {
    Issue.record("No explanation")
    return
  }
  #expect(explanation.verdict == .known(verdict))
  #expect(explanation.decidedBy == .known(source))
  #expect(explanation.mode == .known(mode))
  #expect(explanation.filter == .known(filter))
  #expect((explanation.rule != nil) == (source == .rule))
}

/// A pause that has ended by the time of the request is running again, as the filter sees it,
/// also when the store refuses to record the end and the service answers from the state it had.
@Test(arguments: [false, true])
func aPauseThatHasEndedIsExplainedAsRunning(storeFails: Bool) async throws {
  let contents = TestStoreContents(
    StoredPolicy(rules: [denyDomain], filter: .paused(until: start.wholeSeconds + 60)))
  let service = try ServiceUnderTest(contents: contents)
  service.clock.advance(by: 120)
  contents.fail(storeFails)
  guard
    case .success(.explanation(let explanation)) = try await service.send(
      .explainVerdict(connection: toAPI), as: .reader)
  else {
    Issue.record("No explanation")
    return
  }
  #expect(explanation.verdict == .known(.deny))
  #expect(explanation.filter == .known(.running))
}

/// Explaining reads only: the store gets no commit and the audit log no entry.
@Test func explainingChangesAndRecordsNothing() async throws {
  let contents = TestStoreContents(StoredPolicy(rules: [denyDomain]))
  let service = try ServiceUnderTest(contents: contents)
  let before = try await service.listings()
  for role in CallerRole.allCases {
    _ = try await service.send(.explainVerdict(connection: toAPI), as: role)
  }
  #expect(contents.commitCount == 0)
  #expect(try await service.listings() == before)
  #expect(
    try await service.send(.listAudit(AuditQuery()), as: .reader) == .success(.audit([])))
}

/// What the request decodes to but the service cannot explain, with the reason it gives.
@Test(arguments: [
  (DescribedConnection(codeID: appCodeID, port: 443), "Name the far end"),
  (DescribedConnection(hostname: "example.com", port: nil), "port is required"),
  (DescribedConnection(hostname: "example.com", port: nil, protocol: .udp), "port is required"),
  (DescribedConnection(hostname: "example.com", port: 7, protocol: .icmp), "icmp has no port"),
  (
    DescribedConnection(
      hostname: String(repeating: "a", count: DescribedConnection.maximumHostnameLength + 1),
      port: 443), "hostname may hold at most"
  ),
  (
    DescribedConnection(
      codeID: String(repeating: "a", count: DescribedConnection.maximumProcessLength + 1),
      hostname: "example.com", port: 443), "codeID may hold at most"
  ),
  (
    DescribedConnection(
      path: String(repeating: "a", count: DescribedConnection.maximumProcessLength + 1),
      hostname: "example.com", port: 443), "path may hold at most"
  ),
])
func connectionsThatCannotBeExplainedAreRefused(
  connection: DescribedConnection, reason: String
) async throws {
  let result = try await ServiceUnderTest().send(
    .explainVerdict(connection: connection), as: .reader)
  guard case .failure(.invalidRequest(let given)) = result else {
    Issue.record("Not refused: \(result)")
    return
  }
  #expect(given.hasPrefix(reason), "\(given)")
}

/// Text at its cap is explained; an address alone, or icmp without a port, is enough.
@Test(arguments: [
  DescribedConnection(
    codeID: String(repeating: "a", count: DescribedConnection.maximumProcessLength),
    path: String(repeating: "a", count: DescribedConnection.maximumProcessLength),
    hostname: String(repeating: "a", count: DescribedConnection.maximumHostnameLength),
    port: 443),
  DescribedConnection(address: InternetAddress("192.0.2.7"), port: 443),
  DescribedConnection(address: InternetAddress("192.0.2.7"), port: nil, protocol: .icmp),
])
func connectionsWithinTheLimitsAreExplained(connection: DescribedConnection) async throws {
  let result = try await ServiceUnderTest().send(
    .explainVerdict(connection: connection), as: .reader)
  guard case .success(.explanation) = result else {
    Issue.record("Refused: \(result)")
    return
  }
}
