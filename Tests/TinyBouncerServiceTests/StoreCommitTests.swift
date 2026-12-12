import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

/// What a `SharedTestStore` holds, kept apart from it so a test can read it, fail it and start a
/// second service on it, as after a restart.
final class TestStoreContents: Sendable {
  private let stored: Mutex<TestStoreSnapshot>
  private let failing = Mutex(false)
  private let commits = Mutex(0)

  init(_ stored: StoredPolicy, audit: [AuditEntry] = []) {
    self.stored = Mutex(TestStoreSnapshot(policy: stored, audit: audit))
  }

  var current: TestStoreSnapshot { stored.withLock { $0 } }
  var commitCount: Int { commits.withLock { $0 } }

  /// Every commit from now on throws, keeping nothing, until this is set back.
  func fail(_ on: Bool) {
    failing.withLock { $0 = on }
  }

  fileprivate func commit(_ commit: PolicyCommit) throws {
    try stored.withLock { stored in
      commits.withLock { $0 += 1 }
      if failing.withLock({ $0 }) { throw TestStoreFailure() }
      let store = InMemoryPolicyStore(stored.policy, audit: stored.audit)
      try store.commit(commit)
      stored = TestStoreSnapshot(policy: store.load(), audit: store.audit)
    }
  }
}

/// What a `TestStoreContents` holds: the policy a store loads and its audit log, oldest first.
@dynamicMemberLookup
struct TestStoreSnapshot: Hashable, Sendable {
  var policy: StoredPolicy
  var audit: [AuditEntry]

  subscript<Value>(dynamicMember path: KeyPath<StoredPolicy, Value>) -> Value {
    policy[keyPath: path]
  }
}

struct TestStoreFailure: Error {}

/// A store over `TestStoreContents` that fails on demand.
final class SharedTestStore: PolicyStore {
  let contents: TestStoreContents

  init(_ contents: TestStoreContents) {
    self.contents = contents
  }

  func load() -> StoredPolicy { contents.current.policy }

  func commit(_ commit: PolicyCommit) throws {
    try contents.commit(commit)
  }

  func audit(matching query: AuditQuery, limit: Int) -> StoredAuditPage? {
    let current = contents.current
    return InMemoryPolicyStore(current.policy, audit: current.audit)
      .audit(matching: query, limit: limit)
  }
}

extension ServiceUnderTest {
  /// A service with a test clock and ids that keeps its policy in `contents`.
  init(builtIn: BuiltInRules = .none, contents: TestStoreContents) throws {
    let clock = clock
    let ids = ids
    service = PolicyService(
      state: PolicyState(
        rules: [], builtIn: builtIn, filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: SharedTestStore(contents), now: { clock.now }, newID: { ids.next() },
      serviceSession: Self.serviceSession)
  }

  /// Everything the service lists, and its status: rules, proposals, the audit log and the mode.
  func listings() async throws -> [Result<ControlResponse, ControlError>] {
    [
      try await send(.getStatus, as: .reader),
      try await send(.listRules(RuleQuery()), as: .reader),
      try await send(.listProposals(ProposalQuery()), as: .reader),
      try await send(.listAudit(AuditQuery(limit: AuditQuery.maximumLimit)), as: .reader),
    ]
  }
}

private let start = TestClock.start
private let agent = Caller(role: .agent, name: "example-agent")
private let person = Caller(role: .editor, name: "person")

private let allowRule = Rule(
  id: TestIDs.id(901), definition: sampleDefinition(action: .allow), lifetime: .forever,
  enabled: true, origin: .user, createdBy: "person", createdAt: start)

private func proposal(_ number: Int, expiresAt: Date) -> ProposalRecord {
  ProposalRecord(
    id: TestIDs.id(number),
    changes: [
      .addRule(
        NewRule(
          definition: sampleDefinition(
            action: .allow, remote: .host(DNSName("proposed\(number).example.com")))))
    ],
    rationale: "Needed for a build", requester: agent, createdAt: start, expiresAt: expiresAt)
}

/// A rule, a pending proposal, one that expires a minute after the start, and a pause that ends
/// in an hour.
private func seeded() -> TestStoreContents {
  TestStoreContents(
    StoredPolicy(
      rules: [allowRule],
      proposals: [
        proposal(902, expiresAt: start + Proposal.lifetime),
        proposal(903, expiresAt: start + 60),
      ], filter: .paused(until: start.wholeSeconds + 3600)))
}

/// One request that changes what the store holds, and who sends it.
struct Write: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let request: ControlRequest
  let caller: Caller
}

private let writes: [Write] = [
  Write(
    testDescription: "addRule, applied",
    request: .addRule(NewRule(definition: sampleDefinition(action: .deny))), caller: agent),
  Write(
    testDescription: "addRule, proposed",
    request: .addRule(
      NewRule(definition: sampleDefinition(action: .allow, remote: .domain("new.example.com")))),
    caller: agent),
  Write(
    testDescription: "removeRule",
    request: .removeRule(id: allowRule.id, ifRevision: 1), caller: person),
  Write(
    testDescription: "updateRule",
    request: .updateRule(id: allowRule.id, ifRevision: 1, set: RuleUpdate(enabled: false)),
    caller: agent),
  Write(
    testDescription: "approveProposal",
    request: .approveProposal(id: TestIDs.id(902)), caller: person),
  Write(
    testDescription: "rejectProposal",
    request: .rejectProposal(id: TestIDs.id(902)), caller: person),
  Write(testDescription: "setMode", request: .setMode(.silentDeny), caller: agent),
  Write(testDescription: "pauseFilter", request: .pauseFilter(minutes: 5), caller: person),
  Write(testDescription: "resumeFilter", request: .resumeFilter(), caller: agent),
]

/// A commit the store refuses leaves the service answering exactly as before, and as a service
/// started again on the store answers; once the store accepts it, the same request goes through
/// and a restarted service sees what it made.
@Test(arguments: writes)
func aRefusedCommitChangesNothing(write: Write) async throws {
  let contents = seeded()
  let service = try ServiceUnderTest(contents: contents)
  let before = try await service.listings()
  let storedBefore = contents.current

  contents.fail(true)
  #expect(try await service.send(write.request, as: write.caller) == .failure(.storeUnavailable))
  #expect(contents.commitCount == 1, "the request did not reach the store")
  #expect(contents.current == storedBefore)
  #expect(try await service.listings() == before)
  #expect(try await ServiceUnderTest(contents: contents).listings() == before)

  contents.fail(false)
  guard case .success = try await service.send(write.request, as: write.caller) else {
    Issue.record("The request failed with a working store")
    return
  }
  let after = try await service.listings()
  #expect(after != before)
  #expect(try await ServiceUnderTest(contents: contents).listings() == after)
}

/// A store that refuses every commit, such as one on a full disk, never makes a read fail: the
/// service cannot record that a proposal's time has come, so it reads the proposal as expired and
/// refuses to act on it, while a write of its own still fails and changes nothing.
@Test func readsSurviveAStoreThatRefusesEveryCommit() async throws {
  let contents = seeded()
  let service = try ServiceUnderTest(contents: contents)
  let stored = contents.current
  contents.fail(true)
  service.clock.advance(by: 120)
  let due = TestIDs.id(903)

  for request: ControlRequest in [
    .getStatus, .listRules(RuleQuery()), .getRule(id: allowRule.id),
    .listAudit(AuditQuery()),
  ] {
    guard case .success = try await service.send(request, as: agent) else {
      Issue.record("\(request) failed")
      continue
    }
  }
  guard
    case .success(.proposals(let proposals)) = try await service.send(
      .listProposals(ProposalQuery()), as: agent)
  else {
    Issue.record("listProposals failed")
    return
  }
  #expect(
    proposals.map { [$0.id: $0.status] } == [
      [TestIDs.id(902): .known(.pending)], [due: .known(.expired)],
    ])
  #expect(
    try await service.send(.listProposals(ProposalQuery(status: .pending)), as: agent)
      == .success(.proposals([proposals[0]])))
  #expect(
    try await service.send(.getProposal(id: due), as: agent) == .success(.proposal(proposals[1])))
  for request: ControlRequest in [.approveProposal(id: due), .rejectProposal(id: due)] {
    #expect(
      try await service.send(request, as: person)
        == .failure(.notPending(status: .known(.expired))))
  }
  #expect(
    try await service.send(
      .addRule(NewRule(definition: sampleDefinition(action: .deny))), as: agent)
      == .failure(.storeUnavailable))
  #expect(
    try await service.send(.rejectProposal(id: TestIDs.id(902)), as: person)
      == .failure(.storeUnavailable))
  #expect(contents.current == stored)
  #expect(contents.commitCount > 0, "nothing tried to record the expiry")

  // Once the store works again, the next request records the expiry, once.
  contents.fail(false)
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery()), as: agent)
  else {
    Issue.record("listAudit failed")
    return
  }
  #expect(entries.map(\.proposalID) == [due])
  #expect(contents.current.proposals.map(\.status) == [.pending, .expired])
}

/// What changes nothing never reaches the store, so it answers while the store refuses every
/// commit.
@Test func whatChangesNothingDoesNotNeedTheStore() async throws {
  let contents = seeded()
  let service = try ServiceUnderTest(contents: contents)
  contents.fail(true)
  let requests: [(ControlRequest, Caller)] = [
    (.getStatus, agent),
    (.listRules(RuleQuery()), agent),
    (.getRule(id: allowRule.id), agent),
    (.listProposals(ProposalQuery()), agent),
    (.listAudit(AuditQuery()), agent),
    (.addRule(NewRule(definition: sampleDefinition(action: .deny)), dryRun: true), agent),
    (.removeRule(id: TestIDs.id(999), ifRevision: 1), person),
    (.approveProposal(id: TestIDs.id(999)), person),
  ]
  for (request, caller) in requests {
    if case .failure(.storeUnavailable) = try await service.send(request, as: caller) {
      Issue.record("\(request) needed the store")
    }
  }
  #expect(contents.commitCount == 0)
}

/// A store that cannot be loaded, holding `contents` all the same, and counting what the service
/// tries to commit to it.
final class UnloadableTestStore: PolicyStore {
  let issue: PolicyStoreIssue
  let contents: TestStoreContents

  init(_ issue: PolicyStoreIssue, holding contents: TestStoreContents) {
    self.issue = issue
    self.contents = contents
  }

  func load() throws(PolicyStoreIssue) -> StoredPolicy { throw issue }

  func commit(_ commit: PolicyCommit) throws {
    try contents.commit(commit)
  }

  func audit(matching query: AuditQuery, limit: Int) throws(PolicyStoreIssue) -> StoredAuditPage? {
    throw issue
  }
}

/// Every request a degraded service refuses, from a caller permitted to make each.
private let writesADegradedServiceRefuses: [ControlRequest] = [
  .addRule(NewRule(definition: sampleDefinition(action: .deny))),
  .addRule(NewRule(definition: sampleDefinition(action: .deny)), dryRun: true),
  .removeRule(id: allowRule.id, ifRevision: 1),
  .updateRule(id: allowRule.id, ifRevision: 1, set: RuleUpdate(enabled: false)),
  .approveProposal(id: TestIDs.id(902)),
  .rejectProposal(id: TestIDs.id(902)),
  .setMode(.silentDeny),
  .setMode(.alert, dryRun: true),
  .pauseFilter(minutes: 30),
  .pauseFilter(minutes: 30, dryRun: true),
  .resumeFilter(),
  .resumeFilter(dryRun: true),
  .setAgentAccess(.on),
  .setAgentAccess(.on, dryRun: true),
  .setAgentNarrowAllow(.on),
  .setAgentNarrowAllow(.on, dryRun: true),
]

/// A store that cannot be loaded never leads to a service that allows everything or blocks
/// everything: it serves no rules in `alert` mode, says why, answers reads, refuses every write and
/// never writes to the store.
@Test(arguments: [
  (PolicyStoreIssue.notOurs, StoreIssue.notOurs), (.newer(version: 9), .newer),
  (.unreadable(reason: "rules row 1: its record is not a valid Rule"), .unreadable),
])
func aStoreThatCannotBeLoadedRunsDegraded(issue: PolicyStoreIssue, expected: StoreIssue)
  async throws
{
  let contents = seeded()
  let stored = contents.current
  let clock = TestClock()
  let service = ServiceUnderTest(
    service: PolicyService(
      state: PolicyState(
        rules: [allowRule], filter: .running, mode: .silentAllow, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: UnloadableTestStore(issue, holding: contents), now: { clock.now }))
  clock.advance(by: 2 * Proposal.lifetime)

  let status = FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: .degraded, storeIssue: expected,
    agentAccess: .off, agentNarrowAllow: .off, productVersion: "0.1.0")
  #expect(
    try await service.listings() == [
      .success(.status(status)), .success(.rules([])), .success(.proposals([])),
      .success(.audit([])),
    ])
  #expect(try await service.send(.getRule(id: allowRule.id), as: .reader) == .failure(.notFound))
  // The verdict is the one in force, not the saved policy's, and the answer says why.
  #expect(
    try await service.send(
      .explainVerdict(
        connection: DescribedConnection(
          codeID: CodeID("ABCDE12345/com.example.app")!, hostname: "example.com", port: 443)),
      as: .reader)
      == .success(
        .explanation(
          VerdictExplanation(
            verdict: .known(.ask), decidedBy: .known(.mode), mode: .known(.alert),
            filter: .known(.running), storeIssue: .known(expected)))))
  for request in writesADegradedServiceRefuses {
    #expect(
      try await service.send(request, as: .admin) == .failure(.storeUnavailable), "\(request)")
  }
  #expect(contents.commitCount == 0)
  #expect(contents.current == stored)
}

extension ServiceUnderTest {
  /// `service` with requests sent as encoded envelopes; its clock and ids are its own.
  init(service: PolicyService) {
    self.service = service
  }
}

/// A new install starts in Quiet mode, and a store that holds a mode, an older install's, keeps it.
@Test func aNewInstallIsQuietAndAnOlderOneKeepsItsMode() async throws {
  func mode(of stored: StoredPolicy) async throws -> Open<OperationMode> {
    let service = PolicyService(
      state: .newInstall(productVersion: "0.1.0"), store: InMemoryPolicyStore(stored))
    let reply = await service.handle(
      try JSONEncoder().encode(RequestEnvelope(.getStatus)),
      caller: Caller(role: .reader, name: "test"))
    guard
      case .success(.status(let status)) = try JSONDecoder().decode(
        ResponseEnvelope.self, from: reply
      ).result
    else { throw ControlError.undecodableAnswer }
    return status.mode
  }
  #expect(try await mode(of: StoredPolicy()) == .known(.alertOnRisk))
  #expect(try await mode(of: StoredPolicy(mode: .alert)) == .known(.alert))
  #expect(try await mode(of: StoredPolicy(mode: .silentAllow)) == .known(.silentAllow))
}
