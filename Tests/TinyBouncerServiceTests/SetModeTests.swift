import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let agent = Caller(role: .agent, name: "example-agent")
private let person = Caller(role: .editor, name: "person")

/// One move from a mode to another and what the write gate makes of it for an agent.
struct ModeMove: Sendable, CustomTestStringConvertible {
  let from: OperationMode
  let to: OperationMode
  let effect: ChangeEffect

  var testDescription: String { "\(from) to \(to)" }
}

/// Every move between two modes. Only a move toward silentDeny, along silentDeny < alert <
/// alertOnRisk < silentAllow, is tightening.
let modeMoves: [ModeMove] = [
  ModeMove(from: .alert, to: .silentDeny, effect: .tightening),
  ModeMove(from: .alertOnRisk, to: .silentDeny, effect: .tightening),
  ModeMove(from: .alertOnRisk, to: .alert, effect: .tightening),
  ModeMove(from: .silentAllow, to: .alertOnRisk, effect: .tightening),
  ModeMove(from: .silentAllow, to: .alert, effect: .tightening),
  ModeMove(from: .silentAllow, to: .silentDeny, effect: .tightening),
  ModeMove(from: .silentDeny, to: .alert, effect: .widening),
  ModeMove(from: .silentDeny, to: .alertOnRisk, effect: .widening),
  ModeMove(from: .alert, to: .alertOnRisk, effect: .widening),
  ModeMove(from: .alert, to: .silentAllow, effect: .widening),
  ModeMove(from: .alertOnRisk, to: .silentAllow, effect: .widening),
  ModeMove(from: .silentDeny, to: .silentAllow, effect: .widening),
]

@Test func everyMoveBetweenTwoModesIsListed() {
  let listed = Set(modeMoves.map { [$0.from, $0.to] })
  let all = Set(
    OperationMode.allCases.flatMap { from in
      OperationMode.allCases.filter { $0 != from }.map { [from, $0] }
    })
  #expect(listed == all)
}

/// An agent sets a mode that lets less through at once and gets the mode back; a mode that lets
/// more through waits for a person, and the mode stays as it was. A dry run says which, and
/// changes nothing.
@Test(arguments: modeMoves)
func anAgentTightensTheModeAndProposesWidening(move: ModeMove) async throws {
  let service = ServiceUnderTest(mode: move.from)
  #expect(
    try await service.send(.setMode(move.to, dryRun: true), as: agent)
      == .success(
        .change(move.effect == .tightening ? .wouldApply(.tightening) : .wouldPropose(.widening))))
  #expect(try await service.status().mode == .known(move.from))

  let result = try await service.send(.setMode(move.to, rationale: "Asked for"), as: agent)
  guard case .success(.change(let outcome)) = result else {
    Issue.record("\(result)")
    return
  }
  switch move.effect {
  case .tightening:
    #expect(outcome == .applied(mode: move.to, auditID: outcome.auditID))
    #expect(try await service.status().mode == .known(move.to))
  case .widening:
    #expect(outcome.status == .known(.proposed))
    #expect(outcome.proposal?.changes == [.known(.setMode(move.to))])
    #expect(outcome.proposal?.rationale == "Asked for")
    #expect(try await service.status().mode == .known(move.from))
  }
}

/// A person makes every move at once.
@Test(arguments: modeMoves)
func aPersonSetsAnyMode(move: ModeMove) async throws {
  let service = ServiceUnderTest(mode: move.from)
  guard case .success(.change(let outcome)) = try await service.send(.setMode(move.to), as: person)
  else {
    Issue.record("The mode was not set")
    return
  }
  #expect(outcome.status == .known(.applied))
  #expect(outcome.mode == .known(move.to))
  #expect(try await service.status().mode == .known(move.to))
}

/// Setting the mode the firewall has already changes nothing, so it is refused as a request that
/// makes no sense, dry run or not, for every role that may ask, and records nothing.
@Test(arguments: OperationMode.allCases, [false, true])
func settingTheModeItHasIsRefused(mode: OperationMode, dryRun: Bool) async throws {
  let service = ServiceUnderTest(mode: mode)
  for role in [CallerRole.agent, .admin] {
    #expect(
      try await service.send(.setMode(mode, dryRun: dryRun), as: role)
        == .failure(.invalidRequest(reason: "the mode is \(mode.rawValue) already")))
  }
  #expect(
    try await service.send(.listAudit(AuditQuery()), as: .reader) == .success(.audit([])))
}

/// The audit log keeps the mode before and after, and names no rule.
@Test func aModeChangeIsRecordedWithBeforeAndAfter() async throws {
  let service = ServiceUnderTest(mode: .alert)
  guard
    case .success(.change(let outcome)) = try await service.send(.setMode(.silentDeny), as: agent),
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery()), as: .reader)
  else {
    Issue.record("The mode was not set")
    return
  }
  #expect(
    entries == [
      AuditEntry(
        id: try #require(outcome.auditID), at: TestClock.start,
        actor: AuditActor(identity: agent.identity, role: .agent), action: .setMode,
        result: .applied, beforeMode: .alert, afterMode: .silentDeny)
    ])
}

/// Approving a proposed mode runs it through the gate again, on the approver's authority: the
/// mode is set, the answer lists no rule, and the entry records the approval with the mode before
/// and after. A proposal for the mode the firewall has by then fails, and stays pending.
@Test func approvingAProposedModeSetsIt() async throws {
  let service = ServiceUnderTest(mode: .alert)
  guard
    case .success(.change(let filed)) = try await service.send(.setMode(.silentAllow), as: agent),
    let first = filed.proposal,
    case .success(.change(let again)) = try await service.send(.setMode(.silentAllow), as: agent),
    let second = again.proposal
  else {
    Issue.record("The change was not filed")
    return
  }
  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: first.id), as: person)
  else {
    Issue.record("The proposal was not approved")
    return
  }
  #expect(resolution.rules == [])
  #expect(resolution.proposal.status == .known(.approved))
  #expect(try await service.status().mode == .known(.silentAllow))
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery(limit: 1)), as: .reader)
  else {
    Issue.record("No audit log")
    return
  }
  #expect(
    entries == [
      AuditEntry(
        id: try #require(resolution.auditID), at: TestClock.start,
        actor: AuditActor(identity: person.identity, role: .editor), action: .approveProposal,
        result: .applied, proposalID: first.id, beforeMode: .alert, afterMode: .silentAllow)
    ])

  #expect(
    try await service.send(.approveProposal(id: second.id), as: person)
      == .failure(.invalidRequest(reason: "the mode is silentAllow already")))
  #expect(
    try await service.send(.getProposal(id: second.id), as: .reader)
      == .success(.proposal(second)))
}

/// The mode a store holds is the mode a service starts in, whatever its host passed; a store
/// that holds none leaves the host's. What a service sets is in the store when it answers.
@Test(arguments: [(OperationMode?.some(.silentDeny), OperationMode.silentDeny), (nil, .alert)])
func theStoredModeSurvivesARestart(stored: OperationMode?, expected: OperationMode) async throws {
  let contents = TestStoreContents(StoredPolicy(mode: stored))
  let service = try ServiceUnderTest(contents: contents)
  #expect(try await service.status().mode == .known(expected))

  let next: OperationMode = expected == .silentDeny ? .alert : .silentDeny
  _ = try await service.send(.setMode(next), as: person)
  #expect(contents.current.mode == next)
  #expect(try await ServiceUnderTest(contents: contents).status().mode == .known(next))
}
