import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)
private let expiresAt = Date(timeIntervalSince1970: 1_790_086_400)

private func newRule(_ action: RuleAction, remote: RemoteMatch = .domain("example.com")) -> NewRule
{
  NewRule(
    definition: sampleDefinition(action: action, remote: remote),
    lifetime: .until(Date(timeIntervalSince1970: 1_800_000_000)), enabled: false,
    notes: "Asked for in a test")
}

/// A tightening change is made for every role that may write; a widening one only for editor and
/// admin. The rule's provenance is the caller's: origin `agent` below editor, `user` from it, and
/// the caller's name as `createdBy`. Id and date come from the service, the date in whole seconds.
@Test(arguments: [
  (CallerRole.agent, RuleAction.deny, RuleOrigin.agent),
  (.operator, .deny, .agent),
  (.editor, .deny, .user),
  (.editor, .allow, .user),
  (.admin, .ask, .user),
])
func changesTheCallerMayMakeAreApplied(role: CallerRole, action: RuleAction, origin: RuleOrigin)
  async throws
{
  let service = ServiceUnderTest()
  let caller = Caller(role: role, name: "caller-\(role)")
  let rule = newRule(action)
  let expected = Rule(
    id: TestIDs.id(1), definition: rule.definition, lifetime: rule.lifetime, enabled: false,
    origin: origin, notes: "Asked for in a test", createdBy: "caller-\(role)",
    createdAt: createdAt)
  #expect(
    try await service.send(.addRule(rule, rationale: "Ignored when applied"), as: caller)
      == .success(.change(.applied(expected, auditID: TestIDs.id(2)))))
  #expect(try await service.rules() == [expected])
}

/// A widening change from an agent or operator is filed as a proposal that waits 24 hours, and
/// the rules stay as they were.
@Test(arguments: [CallerRole.agent, .operator])
func wideningChangesBelowEditorAreProposed(role: CallerRole) async throws {
  let service = ServiceUnderTest()
  let rule = newRule(.allow)
  let result = try await service.send(
    .addRule(rule, rationale: "Syncs with the example service"),
    as: Caller(role: role, name: "example-agent"))
  #expect(
    result
      == .success(
        .change(
          .proposed(
            Proposal(
              id: TestIDs.id(1), changes: [.addRule(rule)],
              rationale: "Syncs with the example service", requestedBy: "example-agent",
              status: .pending, createdAt: createdAt, expiresAt: expiresAt),
            auditID: TestIDs.id(2)))))
  #expect(try await service.rules() == [])
}

/// A dry run says what would happen and how the change affects traffic, and changes nothing.
@Test(arguments: [
  (CallerRole.agent, RuleAction.deny, ChangeOutcome.wouldApply(.tightening)),
  (.agent, .allow, .wouldPropose(.widening)),
  (.operator, .ask, .wouldPropose(.widening)),
  (.editor, .allow, .wouldApply(.widening)),
])
func dryRunsChangeNothing(role: CallerRole, action: RuleAction, expected: ChangeOutcome)
  async throws
{
  let service = ServiceUnderTest()
  #expect(
    try await service.send(.addRule(newRule(action), dryRun: true), as: role)
      == .success(.change(expected)))
  #expect(try await service.rules() == [])
  // Nothing was filed either: the next proposal still gets the first id.
  guard
    case .success(.change(let outcome)) = try await service.send(
      .addRule(newRule(.allow, remote: .host("other.example.com"))), as: .agent)
  else {
    Issue.record("No outcome")
    return
  }
  #expect(outcome.proposal?.id == TestIDs.id(1))
}

/// A rule with the same definition, enabled or not, makes the change pointless, whether it would
/// be applied or proposed, dry run or not.
@Test(arguments: [
  (CallerRole.agent, RuleAction.deny, false), (.agent, .allow, false), (.editor, .allow, false),
  (.agent, .deny, true), (.agent, .allow, true),
])
func duplicateDefinitionsAlreadyExist(role: CallerRole, action: RuleAction, dryRun: Bool)
  async throws
{
  let existing = Rule(
    id: TestIDs.id(99), definition: sampleDefinition(action: action), lifetime: .forever,
    enabled: false, origin: .user, createdBy: "test", createdAt: createdAt)
  let service = ServiceUnderTest(rules: [existing])
  let rule = NewRule(definition: existing.definition, notes: "Different notes")
  #expect(
    try await service.send(.addRule(rule, dryRun: dryRun), as: role)
      == .failure(.alreadyExists(ruleID: existing.id)))
  #expect(try await service.rules() == [existing])
}

/// The rationale holds at most 500 Unicode scalars and the notes 1,000. One more is refused
/// whether the change would be applied or proposed; a reader is refused for its role first.
@Test func longTextIsRefusedAtTheCap() async throws {
  let service = ServiceUnderTest()
  // Each "é" written as e and a combining accent is two scalars.
  let rationale = String(repeating: "e\u{301}", count: 250)
  let notes = String(repeating: "n", count: 1000)
  var rule = newRule(.deny)
  rule.notes = notes
  #expect(
    try await service.send(.addRule(rule, rationale: rationale, dryRun: true), as: .agent)
      == .success(.change(.wouldApply(.tightening))))
  rule.notes += "n"
  #expect(
    try await service.send(.addRule(rule, rationale: rationale), as: .editor)
      == .failure(.invalidRequest(reason: "notes may hold at most 1000 characters")))
  rule.notes = notes
  #expect(
    try await service.send(.addRule(rule, rationale: rationale + "x"), as: .agent)
      == .failure(.invalidRequest(reason: "rationale may hold at most 500 characters")))
  #expect(
    try await service.send(.addRule(rule, rationale: rationale + "x"), as: .reader)
      == .failure(.notPermitted(requiredRole: .known(.agent))))
  #expect(try await service.rules() == [])
}

private func propose(_ number: Int, to service: ServiceUnderTest, dryRun: Bool = false)
  async throws -> Result<ControlResponse, ControlError>
{
  // Each from a caller of its own (a name of its own), so that a hundred in a row stay within the write limit.
  try await service.send(
    .addRule(newRule(.allow, remote: .host(DNSName("host\(number).example.com"))), dryRun: dryRun),
    as: Caller(role: .agent, name: "agent-caller-\(number)", session: TestIDs.id(10_000 + number)))
}

/// At most 100 proposals wait at once: the 100th is filed, the 101st refused, dry run too, while
/// changes that need no proposal are still made. A proposal that has expired no longer counts.
@Test func pendingProposalsAreCappedAtOneHundred() async throws {
  let service = ServiceUnderTest()
  for number in 1...100 {
    guard case .success(.change(let outcome)) = try await propose(number, to: service) else {
      Issue.record("Proposal \(number) was not filed")
      return
    }
    #expect(outcome.status == .known(.proposed))
    service.clock.advance(by: 1)
  }
  #expect(try await propose(101, to: service) == .failure(.tooManyProposals))
  #expect(try await propose(101, to: service, dryRun: true) == .failure(.tooManyProposals))
  guard
    case .success(.change(let applied)) = try await service.send(
      .addRule(newRule(.deny)), as: .agent)
  else {
    Issue.record("A tightening change was refused")
    return
  }
  #expect(applied.status == .known(.applied))

  // The first proposal expires at `expiresAt`, the next one a second later. A second before,
  // the first still waits; at that very moment it no longer does.
  service.clock.set(expiresAt - 1)
  #expect(try await propose(101, to: service) == .failure(.tooManyProposals))
  service.clock.set(expiresAt)
  guard case .success(.change(let outcome)) = try await propose(101, to: service) else {
    Issue.record("An expired proposal still counted")
    return
  }
  #expect(outcome.status == .known(.proposed))
  #expect(try await propose(102, to: service) == .failure(.tooManyProposals))
}

/// The service keeps at most as many rules as a rules file holds, so one file can hold them all:
/// the last one fits, one more is refused, dry run or not, and the rules stay as they were.
@Test func rulesAreCappedAtWhatAFileHolds() async throws {
  let rules = (1..<PolicyState.maximumRules).map { number in
    Rule(
      id: TestIDs.id(100_000 + number),
      definition: sampleDefinition(action: .deny, remote: .host(DNSName("h\(number).example"))),
      lifetime: .forever, enabled: true, origin: .user, createdBy: "test", createdAt: createdAt)
  }
  #expect(PolicyState.maximumRules == RulesFile.maximumRules)
  let service = ServiceUnderTest(rules: rules)
  guard
    case .success(.change(let last)) = try await service.send(
      .addRule(newRule(.deny)), as: .agent)
  else {
    Issue.record("The last rule that fits was refused")
    return
  }
  #expect(last.status == .known(.applied))
  let full = ControlError.invalidRequest(reason: "the firewall keeps at most 10000 rules")
  for dryRun in [true, false] {
    #expect(
      try await service.send(.addRule(newRule(.deny, remote: .any), dryRun: dryRun), as: .agent)
        == .failure(full))
  }
  #expect(try await service.rules().count == PolicyState.maximumRules)
}
