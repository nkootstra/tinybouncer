import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

/// The MCP server as the host identifies it: always an agent.
private let mcp = Caller(
  role: .agent, identity: CallerIdentity(kind: .mcp, name: "mcp", session: TestIDs.id(3001)))
/// The command-line tool running as an agent, as it does until it can ask a person.
private let cliAgent = Caller(role: .agent, name: "cli", session: TestIDs.id(3002))
private let person = Caller(role: .editor, name: "person", session: TestIDs.id(3003))

private func deny(_ host: String) -> NewRule {
  NewRule(definition: sampleDefinition(action: .deny, remote: .domain(DNSName(host))))
}

/// One request for each call an agent may make, so an MCP caller is tried on all of them.
private let everyAgentCall: [ControlRequest] = [
  .getStatus, .getVersion, .getCapabilities, .listRules(RuleQuery()), .getRule(id: UUID()),
  .addRule(deny("a.example")), .addRule(deny("a.example"), dryRun: true),
  .removeRule(id: UUID(), ifRevision: 1),
  .updateRule(id: UUID(), ifRevision: 1, set: RuleUpdate(enabled: false)),
  .listProposals(ProposalQuery()), .getProposal(id: UUID()), .listAudit(AuditQuery()),
  .setMode(.silentDeny), .pauseFilter(minutes: 5), .resumeFilter(),
  .explainVerdict(connection: DescribedConnection(hostname: "example.com", port: 443)),
  .exportRules,
  .importRules(RulesFile(rules: [RulesFile.Entry(definition: deny("b.example").definition)])),
  .setAgentAccess(.off), .setAgentAccess(.on), .setAgentNarrowAllow(.off),
  .setAgentNarrowAllow(.on),
]

private func outcome(_ result: Result<ControlResponse, ControlError>) throws -> ChangeOutcome {
  guard case .success(.change(let outcome)) = result else {
    throw ControlError.undecodableAnswer
  }
  return outcome
}

/// On by default. Turning it off is made at once even for an agent, the MCP server included, and
/// recorded with before and after; from then on the MCP server gets `agentAccessOff` for every
/// call, the status too, while every other caller is served as before. Checked by hand to fail
/// when the check looks at the role instead of the kind, or lets reads through.
@Test func offShutsTheMCPServerOutAndNobodyElse() async throws {
  let service = ServiceUnderTest()
  #expect(try await service.status().agentAccess == .known(.on))
  let off = try outcome(try await service.send(.setAgentAccess(.off), as: mcp))
  #expect(off.status == .known(.applied))
  #expect(off.agentAccess == .known(.off))
  #expect(try await service.status().agentAccess == .known(.off))

  for request in everyAgentCall {
    #expect(try await service.send(request, as: mcp) == .failure(.agentAccessOff), "\(request)")
  }
  #expect(
    try await service.send(.addRule(deny("c.example")), as: cliAgent).map(\.isChange)
      == .success(true))
  #expect(
    try await service.send(.listRules(RuleQuery()), as: .reader).map(\.isChange) == .success(false))

  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery(actor: "mcp")), as: .reader)
  else { throw ControlError.undecodableAnswer }
  #expect(entries.count == 1)
  let entry = try #require(entries.first)
  #expect(entry.action == .known(.setAgentAccess))
  #expect(entry.result == .known(.applied))
  #expect(entry.beforeAgentAccess == .known(.on))
  #expect(entry.afterAgentAccess == .known(.off))
  #expect(entry.id == off.auditID)
}

/// Turning it on gives the MCP server back its calls, so only a person makes it: an agent's
/// request is filed as a proposal, which a person approves through the gate again; then the MCP
/// server is served. A dry run says as much, and setting what is in force is refused.
@Test func onlyAPersonTurnsItOn() async throws {
  let service = ServiceUnderTest(agentAccess: .off)
  #expect(
    try await service.send(.setAgentAccess(.on, dryRun: true), as: cliAgent)
      == .success(.change(.wouldPropose(.widening))))
  #expect(
    try await service.send(.setAgentAccess(.off), as: cliAgent)
      == .failure(.invalidRequest(reason: "agent access is off already")))
  let proposed = try outcome(try await service.send(.setAgentAccess(.on), as: cliAgent))
  #expect(proposed.status == .known(.proposed))
  #expect(proposed.proposal?.changes == [.known(.setAgentAccess(.on))])
  #expect(try await service.status().agentAccess == .known(.off))
  #expect(try await service.send(.getStatus, as: mcp) == .failure(.agentAccessOff))

  let proposal = try #require(proposed.proposal)
  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: proposal.id), as: person)
  else {
    Issue.record("The approval failed")
    return
  }
  #expect(resolution.proposal.status == .known(.approved))
  #expect(try await service.status().agentAccess == .known(.on))
  #expect(try await service.send(.getStatus, as: mcp).map(\.isChange) == .success(false))

  let off = try outcome(try await service.send(.setAgentAccess(.off), as: person))
  #expect(off.agentAccess == .known(.off))
  let on = try outcome(try await service.send(.setAgentAccess(.on), as: person))
  #expect(on.status == .known(.applied))
  #expect(on.agentAccess == .known(.on))
}

/// What an agent filed before agent access was turned off is still a person's to approve: the
/// approval is the person's call, not the agent's. That holds for a proposal to turn agent access
/// on as well, filed through the MCP server at a time it was off before.
@Test func proposalsFiledBeforeItWasTurnedOffCanBeApproved() async throws {
  let earlier = TestClock.start - 60
  let turnOn = ProposalRecord(
    id: TestIDs.id(901), changes: [.setAgentAccess(.on)], rationale: "Let me back in",
    requester: mcp, createdAt: earlier, expiresAt: earlier + Proposal.lifetime)
  let service = ServiceUnderTest(proposals: [turnOn], agentAccess: .off)
  // Turned on by a person, the MCP server files a widening change, then a person turns it off.
  _ = try outcome(try await service.send(.setAgentAccess(.on), as: person))
  let filed = try outcome(
    try await service.send(
      .addRule(NewRule(definition: sampleDefinition(action: .allow))), as: mcp))
  let allow = try #require(filed.proposal)
  _ = try outcome(try await service.send(.setAgentAccess(.off), as: person))
  #expect(try await service.send(.listRules(RuleQuery()), as: mcp) == .failure(.agentAccessOff))

  guard
    case .success(.resolution(let approved)) = try await service.send(
      .approveProposal(id: allow.id), as: person)
  else {
    Issue.record("The approval of an agent's proposal failed")
    return
  }
  #expect(approved.rules.map(\.origin) == [.agent])
  guard
    case .success(.resolution(let turnedOn)) = try await service.send(
      .approveProposal(id: turnOn.id), as: person)
  else {
    Issue.record("The approval of turning agent access on failed")
    return
  }
  #expect(turnedOn.proposal.status == .known(.approved))
  #expect(try await service.status().agentAccess == .known(.on))
}

/// The setting is kept in the store with the mode and the filter, so a restart keeps it off.
@Test func itSurvivesARestart() async throws {
  let contents = TestStoreContents(StoredPolicy())
  let first = try ServiceUnderTest(contents: contents)
  _ = try outcome(try await first.send(.setAgentAccess(.off), as: cliAgent))
  #expect(contents.current.agentAccess == .off)
  let second = try ServiceUnderTest(contents: contents)
  #expect(try await second.status().agentAccess == .known(.off))
  #expect(try await second.send(.getStatus, as: mcp) == .failure(.agentAccessOff))
}

/// A service that cannot read its store cannot know whether a person turned agent access off, so
/// it runs with it off: the MCP server is refused, the status says so and why, and nobody can
/// turn it on, since the service saves nothing.
@Test(arguments: [PolicyStoreIssue.notOurs, .newer(version: 9), .unreadable(reason: "damaged")])
func aDegradedServiceShutsAgentsOut(issue: PolicyStoreIssue) async throws {
  let service = ServiceUnderTest(
    service: PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, agentAccess: .on, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: UnloadableTestStore(issue, holding: TestStoreContents(StoredPolicy()))))
  let status = try await service.status()
  #expect(status.agentAccess == .known(.off))
  #expect(status.storeIssue != nil)
  #expect(try await service.send(.getStatus, as: mcp) == .failure(.agentAccessOff))
  #expect(
    try await service.send(.setAgentAccess(.on), as: person) == .failure(.storeUnavailable))
}

/// The check comes right after the role check: an MCP caller above its role is told its role,
/// and a refused call does not count toward its write limit.
@Test func theSwitchComesAfterTheRoleAndBeforeTheLimit() async throws {
  let service = ServiceUnderTest(agentAccess: .off)
  #expect(
    try await service.send(.approveProposal(id: UUID()), as: mcp)
      == .failure(.notPermitted(requiredRole: .known(.editor))))
  for _ in 0..<40 {
    #expect(
      try await service.send(.addRule(deny("d.example")), as: mcp) == .failure(.agentAccessOff))
  }
  _ = try outcome(try await service.send(.setAgentAccess(.on), as: person))
  #expect(
    try await service.send(.addRule(deny("d.example")), as: mcp).map(\.isChange) == .success(true))
}

extension ControlResponse {
  /// Whether it is the outcome of a change, for tests that only need to tell an answer from a
  /// refusal.
  fileprivate var isChange: Bool {
    if case .change = self { true } else { false }
  }
}
