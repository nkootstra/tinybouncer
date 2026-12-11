import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private func id(_ last: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-4000-8000-%012d", last))!
}

private func rule(
  _ id: UUID, createdAt seconds: TimeInterval, action: RuleAction = .allow,
  origin: RuleOrigin = .user, enabled: Bool = true
) -> Rule {
  Rule(
    id: id,
    definition: RuleDefinition(
      process: .codeID(CodeID("EXAMPLE123/com.example.app")!), owner: .me,
      remote: .domain("example.com"),
      ports: .any, protocol: .tcp, direction: .outgoing, action: action, priority: .normal),
    lifetime: .forever, enabled: enabled, origin: origin, createdBy: "test",
    createdAt: Date(timeIntervalSince1970: seconds))
}

private let oldest = rule(id(3), createdAt: 1_790_000_000, action: .deny)
private let sameSecondLowerID = rule(id(1), createdAt: 1_790_000_100, origin: .agent)
private let sameSecondHigherID = rule(id(2), createdAt: 1_790_000_100, enabled: false)
private let newest = rule(id(4), createdAt: 1_790_000_200, action: .ask, origin: .alert)

// The pause ends far in the future, so the service never records its end during a test.
private let state = PolicyState(
  rules: [newest, sameSecondHigherID, oldest, sameSecondLowerID],
  filter: .paused(until: Date(timeIntervalSince1970: 4_070_908_800)), mode: .silentDeny,
  activeProfile: "Work", extensionHealth: .degraded, productVersion: "1.2.3")

private func caller(_ role: CallerRole, name: String) -> Caller {
  Caller(role: role, identity: CallerIdentity(kind: .cli, name: name, session: UUID()))
}

private func client(role: CallerRole = .reader) -> ControlClient {
  .fake(caller(role, name: "test"), state: state)
}

@Test func fakeAnswersFromTheServiceState() async throws {
  let client = client()
  #expect(
    try await client.status()
      == FirewallStatus(
        filter: state.filter, mode: .silentDeny, activeProfile: "Work",
        extensionHealth: .degraded, agentAccess: .on, agentNarrowAllow: .off,
        productVersion: "1.2.3"))
  #expect(try await client.version() == ServiceVersion(productVersion: "1.2.3"))
  #expect(try await client.capabilities() == ServiceCapabilities(calls: Set(ControlCall.allCases)))
  #expect(try await client.rule(id: newest.id) == newest)
}

/// A reader can ask what the firewall would do; while paused, the filter decides.
@Test func fakeExplainsAVerdict() async throws {
  #expect(
    try await client().explainVerdict(
      DescribedConnection(
        codeID: CodeID("EXAMPLE123/com.example.app")!, hostname: "example.com", port: 443))
      == VerdictExplanation(
        verdict: .known(.allow), decidedBy: .known(.filter), mode: .known(.silentDeny),
        filter: .known(state.filter)))
}

@Test func unknownRuleIsNotFound() async {
  await #expect(throws: ControlError.notFound) {
    try await client().rule(id: id(99))
  }
}

/// Oldest first, and the same second ordered by id, whatever order the state holds them in.
@Test(arguments: [
  (RuleQuery(), [oldest, sameSecondLowerID, sameSecondHigherID, newest]),
  (RuleQuery(action: .allow), [sameSecondLowerID, sameSecondHigherID]),
  (RuleQuery(origin: .alert), [newest]),
  (RuleQuery(enabled: false), [sameSecondHigherID]),
  (RuleQuery(action: .allow, enabled: true), [sameSecondLowerID]),
  (RuleQuery(action: .deny, origin: .user, enabled: false), []),
])
func rulesAreFilteredInAStableOrder(query: RuleQuery, expected: [Rule]) async throws {
  #expect(try await client().rules(query: query).map(\.id) == expected.map(\.id))
}

/// A transport that answers every request with the same bytes, standing in for a broken or
/// mismatched service on the other end of the connection.
private struct CannedTransport: ControlTransport {
  let reply: String

  func send(_ request: Data) async throws(ControlError) -> Data {
    Data(reply.utf8)
  }
}

/// The client reads the error before the envelope's version, so a service that speaks another
/// version and refuses this one is reported with the versions it does speak. Anything else at
/// another version is refused naming that version.
@Test(arguments: [
  (
    #"{"apiVersion":2,"error":{"code":"unsupportedVersion","requested":1,"supported":[2,3]}}"#,
    ControlError.unsupportedVersion(requested: 1, supported: [2, 3])
  ),
  (
    #"{"apiVersion":2,"response":{"status":{}}}"#,
    .unsupportedVersion(requested: 1, supported: [2])
  ),
  (
    #"{"apiVersion":2,"error":{"code":"notFound"}}"#,
    .unsupportedVersion(requested: 1, supported: [2])
  ),
  (
    #"{"apiVersion":1,"response":{"version":{"apiVersion":1,"productVersion":"0.1.0"}}}"#,
    .undecodableAnswer
  ),
  ("not json", .undecodableAnswer),
  (#"{"apiVersion":"1","error":{"code":"unavailable"}}"#, .undecodableAnswer),
  (#"{"apiVersion":1,"error":{"code":"unavailable"}}"#, .unavailable),
  (#"{"apiVersion":1,"error":{"code":"quotaExceeded"}}"#, .unrecognized(code: "quotaExceeded")),
])
func badAnswersSurfaceAsErrors(reply: String, expected: ControlError) async {
  let client = ControlClient(transport: CannedTransport(reply: reply))
  await #expect(throws: expected) {
    try await client.status()
  }
}

/// A newer service may support calls this client has never heard of; the client sees the ones it
/// knows and can still use them.
@Test func newCallsInCapabilitiesAreSkipped() async throws {
  let client = ControlClient(
    transport: CannedTransport(
      reply: #"""
        {"apiVersion":1,"response":{"capabilities":{"calls":["getStatus","listConnections","getRule"],"limits":{}}}}
        """#))
  #expect(try await client.capabilities() == ServiceCapabilities(calls: [.getStatus, .getRule]))
}

/// Neither executable can take a role above `agent` without a person confirming it, and each is
/// named for what it is, so what it makes says where it came from. What the fake verifies and
/// observes about each is fictional, and says so by its example names.
@Test(arguments: [(CallerKind.cli, "cli", true), (.mcp, "mcp", false)])
func callersRunAsAgentOnTheFake(caller: CallerKind, name: String, terminal: Bool) throws {
  let session = UUID()
  let fake = caller.fakeCaller(session: session)
  #expect(fake.role == .agent)
  #expect(fake.identity.kind == .known(caller.identityKind))
  #expect(fake.identity.name == name)
  #expect(fake.identity.session == session)
  #expect(fake.identity.code?.teamID == "EXAMPLE123")
  let observed = try #require(fake.identity.observed)
  #expect(observed.path == "/usr/local/bin/tinybouncer-demo")
  #expect(observed.terminal == terminal)
  let launchers = try #require(observed.launchedBy)
  #expect(!launchers.isEmpty)
  #expect(launchers.allSatisfy { $0.path.contains("example") || $0.path.contains("Example") })
}

@Test(arguments: CallerKind.allCases)
func fakeServesAReproducibleDemo(caller: CallerKind) async throws {
  let first = ControlClient.fake(caller)
  let second = ControlClient.fake(caller)
  #expect(try await first.status().extensionHealth == .known(.healthy))
  #expect(try await first.status().productVersion.hasSuffix("-fake"))
  let rules = try await first.rules(query: RuleQuery())
  #expect(!rules.isEmpty)
  #expect(try await second.rules(query: RuleQuery()) == rules)
}

/// The shipping executables' client in the test runner, which is not a tool the app embeds:
/// nothing answers, and nothing is sent to an extension running on the machine.
@Test(arguments: CallerKind.allCases)
func systemClientIsUnavailable(kind: CallerKind) async {
  let client = ControlClient.system(kind)
  await #expect(throws: ControlError.unavailable) { try await client.status() }
  await #expect(throws: ControlError.unavailable) { try await client.version() }
  await #expect(throws: ControlError.unavailable) { try await client.capabilities() }
  await #expect(throws: ControlError.unavailable) { try await client.rules(query: RuleQuery()) }
  await #expect(throws: ControlError.unavailable) { try await client.rule(id: id(1)) }
  await #expect(throws: ControlError.unavailable) {
    try await client.addRule(NewRule(definition: oldest.definition))
  }
  await #expect(throws: ControlError.unavailable) {
    try await client.removeRule(id: id(1), ifRevision: 1)
  }
  await #expect(throws: ControlError.unavailable) {
    try await client.updateRule(id: id(1), ifRevision: 1, set: RuleUpdate(enabled: false))
  }
  await #expect(throws: ControlError.unavailable) { try await client.proposals() }
  await #expect(throws: ControlError.unavailable) { try await client.proposal(id: id(1)) }
  await #expect(throws: ControlError.unavailable) { try await client.approveProposal(id: id(1)) }
  await #expect(throws: ControlError.unavailable) { try await client.rejectProposal(id: id(1)) }
  await #expect(throws: ControlError.unavailable) { try await client.audit() }
  await #expect(throws: ControlError.unavailable) { try await client.alerts() }
  await #expect(throws: ControlError.unavailable) {
    try await client.answerAlert(
      id: id(1),
      answer: AlertChoice(verdict: .deny, server: .thisHost, port: .thisPort, duration: .once))
  }
  await #expect(throws: ControlError.unavailable) { try await client.setMode(.silentDeny) }
  await #expect(throws: ControlError.unavailable) { try await client.pauseFilter(minutes: 5) }
  await #expect(throws: ControlError.unavailable) { try await client.resumeFilter() }
  await #expect(throws: ControlError.unavailable) { try await client.exportRules() }
  await #expect(throws: ControlError.unavailable) {
    try await client.importRules(RulesFile(rules: []))
  }
}

/// The fake imports through the gate: what the demo has already is skipped, an agent's import
/// that may widen is proposed whole, and one that only tightens is made at once.
@Test(arguments: CallerKind.allCases)
func fakeServesImports(kind: CallerKind) async throws {
  let client = ControlClient.fake(kind)
  let export = try await client.exportRules()
  let deny = RuleDefinition(
    process: .any, owner: .anyone, remote: .domain("ads.example"), ports: .any,
    protocol: .any, direction: .both, action: .deny, priority: .normal)
  var allow = deny
  allow.action = .allow
  allow.remote = .domain("cdn.example")
  let widening = RulesFile(
    rules: export.file.rules + [
      RulesFile.Entry(definition: deny), RulesFile.Entry(definition: allow),
    ])
  let proposed = try await client.importRules(widening, rationale: "Shared")
  #expect(proposed.status == .known(.proposed))
  #expect(proposed.added == 2 && proposed.skipped == export.file.rules.count)
  #expect(proposed.proposal?.changes.count == 2)
  let applied = try await client.importRules(RulesFile(rules: [RulesFile.Entry(definition: deny)]))
  #expect(applied.rules?.map(\.origin) == [.import])
}

/// The fake exports the demo rules: every rule a file can hold, and the one of the Work profile
/// left out by id.
@Test func fakeExportsTheRules() async throws {
  let export = try await ControlClient.fake(.cli).exportRules()
  let demo = PolicyState.demo.rules
  #expect(export.leftOut == demo.filter { $0.profile != nil }.map(\.id))
  #expect(export.file.rules.count == demo.count - 1)
  #expect(
    Set(export.file.rules.map(\.definition))
      == Set(demo.filter { $0.profile == nil }.map(\.definition)))
}

/// The fake serves pauses and resumes through the gate: an agent's pause is proposed and the
/// filter keeps running; a resume of a paused filter is made at once, and of a running one refused.
@Test(arguments: CallerKind.allCases)
func fakeServesFilterChanges(kind: CallerKind) async throws {
  let client = ControlClient.fake(kind)
  #expect(try await client.status().filter == .known(.running))
  #expect(try await client.pauseFilter(minutes: 30, dryRun: true) == .wouldPropose(.widening))
  let proposed = try await client.pauseFilter(minutes: 30, rationale: "Installing an update")
  #expect(proposed.proposal?.changes == [.known(.pauseFilter(minutes: 30))])
  #expect(try await client.status().filter == .known(.running))
  await #expect(throws: ControlError.invalidRequest(reason: "the filter is not paused")) {
    try await client.resumeFilter()
  }

  let paused = ControlClient.fake(caller(.agent, name: "test"), state: state)
  #expect(try await paused.resumeFilter(dryRun: true) == .wouldApply(.tightening))
  let resumed = try await paused.resumeFilter(rationale: "Update done")
  #expect(resumed.status == .known(.applied))
  #expect(resumed.filter == .known(.running))
  #expect(try await paused.status().filter == .known(.running))
}

/// The fake serves a change of the mode through the gate as well: an agent's move toward
/// silentDeny is made and the status shows it, a move the other way is proposed.
@Test(arguments: CallerKind.allCases)
func fakeServesModeChanges(caller: CallerKind) async throws {
  let client = ControlClient.fake(caller)
  #expect(try await client.status().mode == .known(.alert))
  #expect(try await client.setMode(.silentDeny, dryRun: true) == .wouldApply(.tightening))
  let applied = try await client.setMode(.silentDeny, rationale: "Lock down")
  #expect(applied.status == .known(.applied))
  #expect(applied.mode == .known(.silentDeny))
  #expect(try await client.status().mode == .known(.silentDeny))
  let proposed = try await client.setMode(.silentAllow)
  #expect(proposed.proposal?.changes == [.known(.setMode(.silentAllow))])
  #expect(try await client.status().mode == .known(.silentDeny))
  await #expect(throws: ControlError.invalidRequest(reason: "the mode is silentDeny already")) {
    try await client.setMode(.silentDeny)
  }
}

/// The fake holds no alerts, and no executable may list or answer one: each is refused for its
/// role before the service looks at the alert.
@Test func fakeRefusesAlertsBelowAdmin() async throws {
  for kind in CallerKind.allCases {
    await #expect(throws: ControlError.notPermitted(requiredRole: .known(.admin))) {
      try await ControlClient.fake(kind).alerts()
    }
  }
  let admin = ControlClient.fake(caller(.admin, name: "app"))
  #expect(try await admin.alerts().isEmpty)
  await #expect(throws: ControlError.notFound) {
    try await admin.answerAlert(
      id: id(1),
      answer: AlertChoice(verdict: .deny, server: .thisHost, port: .thisPort, duration: .once))
  }
}

/// A person approving the demo's proposal gets a rule that still says the fictional agent asked
/// for it; the executables, which run as agents, cannot approve it.
@Test func fakeServesApprovals() async throws {
  let proposal = try #require(try await ControlClient.fake(.cli).proposals().first)
  for kind in CallerKind.allCases {
    await #expect(throws: ControlError.notPermitted(requiredRole: .known(.editor))) {
      try await ControlClient.fake(kind).approveProposal(id: proposal.id)
    }
  }
  let person = ControlClient.fake(caller(.editor, name: "person"))
  let resolution = try await person.approveProposal(id: proposal.id)
  #expect(resolution.proposal.status == .known(.approved))
  #expect(resolution.rules.map(\.origin) == [.agent])
  #expect(resolution.rules.map(\.createdBy) == [proposal.requestedBy])
  await #expect(throws: ControlError.notPending(status: .known(.approved))) {
    try await person.rejectProposal(id: proposal.id)
  }
}

/// The demo has one fictional proposal waiting, far from expiring.
@Test func fakeServesTheDemoProposal() async throws {
  let client = ControlClient.fake(.cli)
  let proposals = try await client.proposals(query: ProposalQuery(status: .pending))
  #expect(proposals.count == 1)
  let proposal = try #require(proposals.first)
  #expect(try await client.proposal(id: proposal.id) == proposal)
  #expect(proposal.rationale.hasPrefix("Fictional"))
  #expect(proposal.expiresAt > Date(timeIntervalSince1970: 4_000_000_000))
  #expect(try await client.proposals(query: ProposalQuery(status: .approved)).isEmpty)
}

/// The fake serves writes through the same gate, and the service records which executable asked:
/// an agent's widening change becomes a proposal by `cli` or `mcp`, a tightening one a rule.
@Test(arguments: CallerKind.allCases)
func fakeServesWritesForEachCaller(caller: CallerKind) async throws {
  let client = ControlClient.fake(caller, state: state)
  var allow = oldest.definition
  allow.action = .allow
  allow.remote = .host("api.example.com")
  let proposed = try await client.addRule(NewRule(definition: allow), rationale: "Needed")
  #expect(proposed.status == .known(.proposed))
  let name = caller.fakeCaller(session: UUID()).name
  #expect(proposed.proposal?.requestedBy == name)
  #expect(proposed.proposal?.changes == [.known(.addRule(NewRule(definition: allow)))])

  var deny = allow
  deny.action = .deny
  let applied = try await client.addRule(NewRule(definition: deny))
  #expect(applied.rule?.origin == .agent)
  #expect(applied.rule?.createdBy == name)
  #expect(
    try await client.rules(query: RuleQuery(action: .deny)).contains { $0.definition == deny })

  await #expect(throws: ControlError.alreadyExists(ruleID: oldest.id)) {
    try await client.addRule(NewRule(definition: oldest.definition), dryRun: true)
  }

  // Disabling an allow rule tightens and is made, at the next revision; enabling it again would
  // widen, so it is proposed.
  let disabled = try await client.updateRule(
    id: sameSecondLowerID.id, ifRevision: 1, set: RuleUpdate(enabled: false))
  #expect(disabled.rule?.enabled == false)
  #expect(disabled.rule?.revision == 2)
  let enabling = try await client.updateRule(
    id: sameSecondLowerID.id, ifRevision: 2, set: RuleUpdate(enabled: true), dryRun: true)
  #expect(enabling == .wouldPropose(.widening))
  var removable = sameSecondLowerID
  removable.enabled = false
  removable.revision = 2

  // Removing an allow rule tightens and is made; removing the deny rule is proposed.
  let removed = try await client.removeRule(id: sameSecondLowerID.id, ifRevision: 2)
  #expect(removed.rule == removable)
  let proposedRemoval = try await client.removeRule(
    id: oldest.id, ifRevision: 1, rationale: "Not needed")
  #expect(
    proposedRemoval.proposal?.changes == [.known(.removeRule(id: oldest.id, ifRevision: 1))])
  await #expect(throws: ControlError.revisionConflict(current: 1)) {
    try await client.removeRule(id: oldest.id, ifRevision: 2)
  }
  await #expect(throws: ControlError.notFound) {
    try await client.removeRule(id: sameSecondLowerID.id, ifRevision: 2)
  }

  // Every change made or filed above is in the audit log, newest first, under the caller's name.
  let audit = try await client.audit().entries
  #expect(
    audit.map(\.id)
      == [
        proposedRemoval.auditID, removed.auditID, disabled.auditID, applied.auditID,
        proposed.auditID,
      ].compactMap { $0 })
  #expect(audit.allSatisfy { $0.actor.identity.name == name })
  // One client is one session, and the fake records what it verified and observed about it in
  // every entry.
  let identity = try #require(audit.first?.actor.identity)
  #expect(identity.observed?.launchedBy?.isEmpty == false)
  #expect(audit.allSatisfy { $0.actor.identity == identity })
  #expect(audit.allSatisfy { $0.actor.claimedClient == nil })
  #expect(try await client.audit(query: AuditQuery(session: identity.session)).entries == audit)
}

/// Each client of the fake is a connection of its own: its writes carry a session no other
/// client has, and what it claims about itself is recorded beside it, never in place of it.
@Test func eachFakeClientIsASessionAndItsClaimIsRecordedApart() async throws {
  var first = ControlClient.fake(.mcp, state: state)
  first.claimedClient = ClaimedClient(name: "Example Agent", version: "2.0")
  let second = ControlClient.fake(.mcp, state: state)
  var deny = oldest.definition
  deny.action = .deny
  deny.remote = .host("first.example.com")
  _ = try await first.addRule(NewRule(definition: deny))
  let firstEntry = try #require(try await first.audit().entries.first)
  deny.remote = .host("second.example.com")
  _ = try await second.addRule(NewRule(definition: deny))
  let secondEntry = try #require(try await second.audit().entries.first)
  #expect(firstEntry.actor.identity.session != secondEntry.actor.identity.session)
  #expect(firstEntry.actor.identity.name == "mcp")
  #expect(firstEntry.actor.claimedClient == ClaimedClient(name: "Example Agent", version: "2.0"))
  #expect(secondEntry.actor.claimedClient == nil)
}
