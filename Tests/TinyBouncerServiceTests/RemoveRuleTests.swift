import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)
private let expiresAt = Date(timeIntervalSince1970: 1_790_086_400)

/// A rule at revision 3, so a request that names revision 1 is out of date.
private func existing(_ action: RuleAction, number: Int = 70) -> Rule {
  Rule(
    id: TestIDs.id(number), revision: 3,
    definition: sampleDefinition(
      action: action, remote: .host(DNSName("host\(number).example.com"))),
    lifetime: .forever, enabled: true, origin: .user, notes: "Made by a person",
    createdBy: "person", createdAt: createdAt)
}

/// Removing an allow rule only takes traffic away, so every role that may write makes it; removing
/// a deny or ask rule may let traffic through, so only editor and admin make it, and agent and
/// operator file a proposal. `applied` carries the rule as it was removed.
@Test(arguments: [
  (CallerRole.agent, RuleAction.allow, true), (.operator, .allow, true), (.editor, .deny, true),
  (.admin, .ask, true), (.agent, .deny, false), (.operator, .ask, false),
])
func removalsAreMadeOrProposedByEffect(role: CallerRole, action: RuleAction, applied: Bool)
  async throws
{
  let rule = existing(action)
  let service = ServiceUnderTest(rules: [rule])
  let result = try await service.send(
    .removeRule(id: rule.id, ifRevision: 3, rationale: "Not needed any more"),
    as: Caller(role: role, name: "example-agent"))
  if applied {
    #expect(result == .success(.change(.applied(rule, auditID: TestIDs.id(1)))))
    #expect(try await service.rules() == [])
  } else {
    #expect(
      result
        == .success(
          .change(
            .proposed(
              Proposal(
                id: TestIDs.id(1), changes: [.removeRule(id: rule.id, ifRevision: 3)],
                rationale: "Not needed any more", requestedBy: "example-agent", status: .pending,
                createdAt: createdAt, expiresAt: expiresAt), auditID: TestIDs.id(2)))))
    #expect(try await service.rules() == [rule])
  }
}

/// A dry run says what would happen and changes nothing.
@Test(arguments: [
  (CallerRole.agent, RuleAction.allow, ChangeOutcome.wouldApply(.tightening)),
  (.agent, .deny, .wouldPropose(.widening)),
  (.agent, .ask, .wouldPropose(.widening)),
  (.editor, .deny, .wouldApply(.widening)),
])
func removalDryRunsChangeNothing(role: CallerRole, action: RuleAction, expected: ChangeOutcome)
  async throws
{
  let rule = existing(action)
  let service = ServiceUnderTest(rules: [rule])
  #expect(
    try await service.send(.removeRule(id: rule.id, ifRevision: 3, dryRun: true), as: role)
      == .success(.change(expected)))
  #expect(try await service.rules() == [rule])
  #expect(
    try await service.send(.listProposals(ProposalQuery()), as: .reader)
      == .success(.proposals([])))
}

/// An unknown id is `notFound`; a revision other than the rule's is `revisionConflict` naming the
/// current one, older or newer, dry run or not, whatever the gate would decide. A reader is
/// refused for its role before either.
@Test(arguments: [false, true])
func removalOfAnUnseenRuleIsRefused(dryRun: Bool) async throws {
  let rule = existing(.allow)
  let service = ServiceUnderTest(rules: [rule])
  for role in [CallerRole.agent, .admin] {
    #expect(
      try await service.send(
        .removeRule(id: TestIDs.id(99), ifRevision: 3, dryRun: dryRun), as: role)
        == .failure(.notFound))
    for revision in [1, 2, 4] {
      #expect(
        try await service.send(
          .removeRule(id: rule.id, ifRevision: revision, dryRun: dryRun), as: role)
          == .failure(.revisionConflict(current: 3)))
    }
  }
  #expect(
    try await service.send(.removeRule(id: TestIDs.id(99), ifRevision: 3), as: .reader)
      == .failure(.notPermitted(requiredRole: .known(.agent))))
  #expect(try await service.rules() == [rule])
}

/// The rationale of a removal is capped like that of any write.
@Test func removalRationaleIsCapped() async throws {
  let rule = existing(.deny)
  let service = ServiceUnderTest(rules: [rule])
  #expect(
    try await service.send(
      .removeRule(id: rule.id, ifRevision: 3, rationale: String(repeating: "r", count: 501)),
      as: .agent)
      == .failure(.invalidRequest(reason: "rationale may hold at most 500 characters")))
}

private let person = Caller(role: .editor, name: "person")

/// A proposed removal is made when a person approves it, with the rule as removed in the answer.
/// One whose rule was removed meanwhile fails with `notFound`, or changed meanwhile with
/// `revisionConflict`, and stays pending for a person to reject.
@Test func approvalRechecksTheRuleARemovalNames() async throws {
  let deny = existing(.deny, number: 70)
  let other = existing(.deny, number: 71)
  let service = ServiceUnderTest(rules: [deny, other])
  let agent = Caller(role: .agent, name: "example-agent")
  for rule in [deny, other] {
    guard
      case .success(.change(let outcome)) = try await service.send(
        .removeRule(id: rule.id, ifRevision: 3), as: agent),
      outcome.status == .known(.proposed)
    else {
      Issue.record("The removal of \(rule.id) was not proposed")
      return
    }
  }
  // Each proposal and the audit entry recording it take an id: 1 and 2, then 3 and 4.
  let first = TestIDs.id(1)
  let second = TestIDs.id(3)

  // A person removes the rule the first proposal names; approving that proposal now finds nothing.
  #expect(
    try await service.send(.removeRule(id: deny.id, ifRevision: 3), as: person)
      == .success(.change(.applied(deny, auditID: TestIDs.id(5)))))
  #expect(try await service.send(.approveProposal(id: first), as: person) == .failure(.notFound))
  #expect(try await status(of: first, in: service) == .known(.pending))

  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: second), as: person)
  else {
    Issue.record("The second removal was not approved")
    return
  }
  #expect(resolution.rules == [other])
  #expect(resolution.proposal.status == .known(.approved))
  #expect(try await service.rules() == [])
}

/// A removal proposed for an earlier revision than the rule has now fails approval with the
/// current revision and stays pending.
@Test func approvalOfARemovalForAnOlderRevisionConflicts() async throws {
  let rule = existing(.deny)
  let stale = ProposalRecord(
    id: TestIDs.id(50), changes: [.removeRule(id: rule.id, ifRevision: 2)], rationale: "Old",
    requester: Caller(role: .agent, name: "example-agent"), createdAt: createdAt,
    expiresAt: createdAt + Proposal.lifetime)
  let service = ServiceUnderTest(rules: [rule], proposals: [stale])
  #expect(
    try await service.send(.approveProposal(id: stale.id), as: person)
      == .failure(.revisionConflict(current: 3)))
  #expect(try await status(of: stale.id, in: service) == .known(.pending))
  #expect(try await service.rules() == [rule])
}

private func status(of id: UUID, in service: ServiceUnderTest) async throws
  -> Open<ProposalStatus>?
{
  guard
    case .success(.proposal(let proposal)) = try await service.send(
      .getProposal(id: id), as: .reader)
  else { return nil }
  return proposal.status
}
