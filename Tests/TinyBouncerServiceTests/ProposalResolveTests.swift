import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = Date(timeIntervalSince1970: 1_790_000_000)
private let requester = Caller(role: .agent, name: "example-agent")
private let person = Caller(role: .editor, name: "person")

private func newRule(_ host: String, action: RuleAction = .allow) -> NewRule {
  NewRule(
    definition: sampleDefinition(action: action, remote: .host(DNSName(host))),
    notes: "For \(host)")
}

private func record(_ changes: [PolicyChange], number: Int = 50) -> ProposalRecord {
  ProposalRecord(
    id: TestIDs.id(number),
    changes: changes.isEmpty ? [.addRule(newRule("a.example.com"))] : changes,
    rationale: "Needed", requester: requester, createdAt: start,
    expiresAt: start + Proposal.lifetime)
}

private func resolution(_ result: Result<ControlResponse, ControlError>) -> ProposalResolution? {
  guard case .success(.resolution(let resolution)) = result else { return nil }
  return resolution
}

/// An approved agent proposal becomes rules with the agent's provenance, made on the approver's
/// authority, all of them; the proposal records who approved it and when, in whole seconds.
@Test(arguments: [CallerRole.editor, .admin])
func approvalMakesEveryChangeWithTheRequestersProvenance(approver: CallerRole) async throws {
  let changes: [PolicyChange] = [
    .addRule(newRule("a.example.com")), .addRule(newRule("b.example.com", action: .ask)),
  ]
  let service = ServiceUnderTest(proposals: [record(changes)])
  let result = try await service.send(
    .approveProposal(id: TestIDs.id(50)), as: Caller(role: approver, name: "person"))
  let resolved = try #require(resolution(result))
  let now = TestClock.start
  let expectedRules = changes.enumerated().map { index, change in
    guard case .addRule(let new) = change else { fatalError("Only addRule exists") }
    return Rule(
      id: TestIDs.id(index + 1), definition: new.definition, lifetime: new.lifetime,
      enabled: new.enabled, origin: .agent, notes: new.notes, createdBy: "example-agent",
      createdAt: now)
  }
  #expect(resolved.rules == expectedRules)
  #expect(
    resolved.proposal
      == Proposal(
        id: TestIDs.id(50), changes: changes, rationale: "Needed", requestedBy: "example-agent",
        status: .approved, createdAt: start, expiresAt: start + Proposal.lifetime,
        resolvedBy: "person", resolvedAt: now))
  #expect(try await service.rules() == expectedRules)
}

@Test func rejectionChangesNothing() async throws {
  let service = ServiceUnderTest(proposals: [record([])])
  let resolved = try #require(
    resolution(try await service.send(.rejectProposal(id: TestIDs.id(50)), as: person)))
  #expect(resolved.rules == [])
  #expect(resolved.proposal.status == .known(.rejected))
  #expect(resolved.proposal.resolvedBy == "person")
  #expect(resolved.proposal.resolvedAt == TestClock.start.wholeSeconds)
  #expect(try await service.rules() == [])
}

/// Only a pending proposal can be approved or rejected; once approved, rejected or expired, the
/// answer names its status. Expiry counts from the very second of `expiresAt`.
@Test(arguments: [true, false])
func onlyPendingProposalsAreResolved(approve: Bool) async throws {
  func send(_ id: UUID) -> ControlRequest {
    approve ? .approveProposal(id: id) : .rejectProposal(id: id)
  }
  let service = ServiceUnderTest(proposals: [record([], number: 1), record([], number: 2)])
  _ = try #require(
    resolution(try await service.send(.approveProposal(id: TestIDs.id(1)), as: person)))
  #expect(
    try await service.send(send(TestIDs.id(1)), as: person)
      == .failure(.notPending(status: .known(.approved))))
  _ = try #require(
    resolution(try await service.send(.rejectProposal(id: TestIDs.id(2)), as: person)))
  #expect(
    try await service.send(send(TestIDs.id(2)), as: person)
      == .failure(.notPending(status: .known(.rejected))))

  let expiring = ServiceUnderTest(proposals: [record([])])
  expiring.clock.set(start + Proposal.lifetime)
  #expect(
    try await expiring.send(send(TestIDs.id(50)), as: person)
      == .failure(.notPending(status: .known(.expired))))
  #expect(
    try await expiring.send(send(TestIDs.id(99)), as: person) == .failure(.notFound))
}

/// A proposal holding a change that cannot be made by now fails the approval with that change's
/// error and makes none of its changes; it stays pending, so a person can still reject it.
@Test func approvalIsAllOrNothing() async throws {
  let existing = Rule(
    id: TestIDs.id(70), definition: newRule("b.example.com").definition, lifetime: .forever,
    enabled: true, origin: .user, createdBy: "person", createdAt: start)
  let service = ServiceUnderTest(
    rules: [existing],
    proposals: [
      record([.addRule(newRule("a.example.com")), .addRule(newRule("b.example.com"))])
    ])
  #expect(
    try await service.send(.approveProposal(id: TestIDs.id(50)), as: person)
      == .failure(.alreadyExists(ruleID: existing.id)))
  #expect(try await service.rules() == [existing])
  guard
    case .success(.proposal(let proposal)) = try await service.send(
      .getProposal(id: TestIDs.id(50)), as: .reader)
  else {
    Issue.record("The proposal is gone")
    return
  }
  #expect(proposal.status == .known(.pending))
  #expect(
    resolution(try await service.send(.rejectProposal(id: TestIDs.id(50)), as: person)) != nil)
}

/// Two changes in one proposal that add the same rule cannot both be made.
@Test func approvalRefusesAProposalThatDuplicatesItself() async throws {
  let service = ServiceUnderTest(
    proposals: [record([.addRule(newRule("a.example.com")), .addRule(newRule("a.example.com"))])])
  #expect(
    try await service.send(.approveProposal(id: TestIDs.id(50)), as: person)
      == .failure(.alreadyExists(ruleID: TestIDs.id(1))))
  #expect(try await service.rules() == [])
}

/// An agent can file a proposal but never resolve one, its own included.
@Test(arguments: [CallerRole.reader, .agent, .operator])
func onlyEditorsResolveProposals(role: CallerRole) async throws {
  let service = ServiceUnderTest(proposals: [record([])])
  for request in [
    ControlRequest.approveProposal(id: TestIDs.id(50)), .rejectProposal(id: TestIDs.id(50)),
  ] {
    #expect(
      try await service.send(request, as: Caller(role: role, name: "example-agent"))
        == .failure(.notPermitted(requiredRole: .known(.editor))))
  }
  #expect(try await service.rules() == [])
}
