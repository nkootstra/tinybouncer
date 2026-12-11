import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let agent = Caller(role: .agent, name: "agent", session: TestIDs.id(3101))
private let person = Caller(role: .editor, name: "person", session: TestIDs.id(3102))

private func outcome(_ result: Result<ControlResponse, ControlError>) throws -> ChangeOutcome {
  guard case .success(.change(let outcome)) = result else { throw ControlError.undecodableAnswer }
  return outcome
}

/// Off by default and said so in the status. Turning it on gives agents power, so an agent's
/// request is a proposal and a dry run says why; a person's is made at once, with before and
/// after in the audit log. Checked by hand to fail when `effect` calls turning it on tightening.
@Test func offByDefaultAndOnlyAPersonTurnsItOn() async throws {
  let service = ServiceUnderTest()
  #expect(try await service.status().agentNarrowAllow == .known(.off))
  #expect(
    try await service.send(.setAgentNarrowAllow(.on, dryRun: true), as: agent)
      == .success(.change(.wouldPropose(.widening))))
  let proposed = try outcome(try await service.send(.setAgentNarrowAllow(.on), as: agent))
  #expect(proposed.status == .known(.proposed))
  #expect(proposed.proposal?.changes == [.known(.setAgentNarrowAllow(.on))])
  #expect(try await service.status().agentNarrowAllow == .known(.off))

  let on = try outcome(try await service.send(.setAgentNarrowAllow(.on), as: person))
  #expect(on.status == .known(.applied))
  #expect(on.agentNarrowAllow == .known(.on))
  #expect(try await service.status().agentNarrowAllow == .known(.on))

  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery(actor: "person")), as: .reader)
  else { throw ControlError.undecodableAnswer }
  let entry = try #require(entries.first)
  #expect(entry.action == .known(.setAgentNarrowAllow))
  #expect(entry.beforeAgentNarrowAllow == .known(.off))
  #expect(entry.afterAgentNarrowAllow == .known(.on))
  #expect(entry.id == on.auditID)
}

/// A person approving the agent's proposal turns it on, through the gate again.
@Test func approvingTheProposalTurnsItOn() async throws {
  let service = ServiceUnderTest()
  let proposed = try outcome(try await service.send(.setAgentNarrowAllow(.on), as: agent))
  let proposal = try #require(proposed.proposal)
  guard
    case .success(.resolution) = try await service.send(
      .approveProposal(id: proposal.id), as: person)
  else { throw ControlError.undecodableAnswer }
  #expect(try await service.status().agentNarrowAllow == .known(.on))
}

/// Turning it off takes power from agents, so any caller who may write does it at once; the value
/// in force is refused.
@Test func anyoneWhoMayWriteTurnsItOff() async throws {
  let service = ServiceUnderTest(agentNarrowAllow: .on)
  #expect(
    try await service.send(.setAgentNarrowAllow(.on), as: agent)
      == .failure(.invalidRequest(reason: "narrow allows by agents are on already")))
  let off = try outcome(try await service.send(.setAgentNarrowAllow(.off), as: agent))
  #expect(off.status == .known(.applied))
  #expect(off.agentNarrowAllow == .known(.off))
  #expect(try await service.status().agentNarrowAllow == .known(.off))
  #expect(
    try await service.send(.setAgentNarrowAllow(.off), as: .reader)
      == .failure(.notPermitted(requiredRole: .known(.agent))))
}

/// Kept in the store, so a restart keeps it.
@Test func theNarrowAllowSettingSurvivesARestart() async throws {
  let contents = TestStoreContents(StoredPolicy())
  let first = try ServiceUnderTest(contents: contents)
  _ = try outcome(try await first.send(.setAgentNarrowAllow(.on), as: person))
  #expect(contents.current.agentNarrowAllow == .on)
  let second = try ServiceUnderTest(contents: contents)
  #expect(try await second.status().agentNarrowAllow == .known(.on))
}

/// A service that cannot read its store cannot know what a person allowed, so it runs with it off.
@Test(arguments: [PolicyStoreIssue.notOurs, .newer(version: 9), .unreadable(reason: "damaged")])
func aDegradedServiceTurnsNarrowAllowOff(issue: PolicyStoreIssue) async throws {
  let service = ServiceUnderTest(
    service: PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, agentAccess: .on, agentNarrowAllow: .on,
        extensionHealth: .healthy, productVersion: "0.1.0"),
      store: UnloadableTestStore(issue, holding: TestStoreContents(StoredPolicy()))))
  #expect(try await service.status().agentNarrowAllow == .known(.off))
}
