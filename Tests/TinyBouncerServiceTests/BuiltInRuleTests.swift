import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = TestClock.start
private let person = Caller(role: .editor, name: "person")
private let resolver = testBuiltIns.table[0]
private let clock = testBuiltIns.table[1]

/// A connection the first test rule covers: the resolver reaching any server on 53.
private let lookup = DescribedConnection(
  codeID: CodeID("apple/com.example.resolver")!, hostname: "dns.example.net", port: 53,
  protocol: .udp)

private func applied(_ result: Result<ControlResponse, ControlError>) -> (
  rule: Rule, auditID: UUID
)? {
  guard case .success(.change(let outcome)) = result, outcome.status == .known(.applied),
    let rule = outcome.rule, let auditID = outcome.auditID
  else { return nil }
  return (rule, auditID)
}

private func builtInRules(_ service: ServiceUnderTest) async throws -> [Rule] {
  try await service.rules().filter { $0.origin == .builtIn }
}

/// A built-in rule is a rule to every reader: listed with origin `builtIn`, at revision 1, on,
/// forever, made by the product, with its sentence as notes, in the order of the table, and found
/// by id and by the origin filter. The default table is empty.
@Test func builtInRulesAreListedAsRules() async throws {
  let service = ServiceUnderTest(builtIn: testBuiltIns)
  let expected = Rule(
    id: resolver.id, definition: resolver.definition, lifetime: .forever, enabled: true,
    origin: .builtIn, notes: "Lets the system look up names.", createdBy: "Tiny Bouncer",
    createdAt: Date(timeIntervalSince1970: 0))
  #expect(try await builtInRules(service).first == expected)
  #expect(
    try await service.send(.getRule(id: resolver.id), as: .reader) == .success(.rule(expected)))
  #expect(
    try await service.send(.listRules(RuleQuery(origin: .builtIn)), as: .reader)
      == .success(.rules(try await builtInRules(service))))
  #expect(try await builtInRules(service).map(\.id) == [resolver.id, clock.id])
  #expect(try await ServiceUnderTest().rules().isEmpty)
}

/// They list first, before the person's rules, and are not counted toward the cap on rules.
@Test func theyDoNotCountTowardsTheCap() async throws {
  let rules = (0..<(PolicyState.maximumRules - 1)).map { number in
    Rule(
      id: UUID(),
      definition: sampleDefinition(
        action: .allow, remote: .host(DNSName("h\(number).example.com"))),
      lifetime: .forever, enabled: true, origin: .user, createdBy: "person", createdAt: start)
  }
  let service = ServiceUnderTest(rules: rules, builtIn: testBuiltIns)
  let new = NewRule(definition: sampleDefinition(action: .deny), lifetime: .forever)
  guard applied(try await service.send(.addRule(new), as: person)) != nil else {
    Issue.record("The last rule that fits was refused")
    return
  }
  let over = NewRule(
    definition: sampleDefinition(action: .deny, remote: .domain("example.org")), lifetime: .forever)
  guard case .failure(.invalidRequest) = try await service.send(.addRule(over), as: person)
  else {
    Issue.record("A rule past the cap was made")
    return
  }
  #expect(try await service.rules().count == PolicyState.maximumRules + testBuiltIns.table.count)
}

/// The deciding rule of a verdict is named, built in or not, and the filter's policy holds it.
@Test func aBuiltInRuleDecidesAndIsNamed() async throws {
  let service = ServiceUnderTest(builtIn: testBuiltIns, mode: .silentDeny)
  #expect(
    try await service.send(.explainVerdict(connection: lookup), as: .reader)
      == .success(
        .explanation(
          VerdictExplanation(
            verdict: .known(.allow), decidedBy: .known(.rule),
            rule: ExplainedRule(id: resolver.id, revision: 1, action: .allow),
            mode: .known(.silentDeny), filter: .known(.running)))))
}

/// Switching one off takes it out of the verdict and out of the filter's policy, counts as a
/// revision, is audited as an update with the rule before and after, and leaves the other alone.
/// Switching it on again counts again.
@Test func switchingARuleOffAndOn() async throws {
  let service = ServiceUnderTest(builtIn: testBuiltIns, mode: .silentDeny)
  let off = RuleUpdate(enabled: false)
  guard
    let (after, auditID) = applied(
      try await service.send(.updateRule(id: resolver.id, ifRevision: 1, set: off), as: person))
  else {
    Issue.record("The switch was refused")
    return
  }
  #expect(after.revision == 2 && !after.enabled && after.origin == .builtIn)
  guard
    case .success(.explanation(let explanation)) = try await service.send(
      .explainVerdict(connection: lookup), as: .reader)
  else { return }
  #expect(explanation.verdict == .known(.deny) && explanation.decidedBy == .known(.mode))
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery()), as: .reader)
  else { return }
  let entry = try #require(entries.first { $0.id == auditID })
  #expect(entry.action == .known(.updateRule) && entry.before?.enabled == true)
  #expect(entry.after == after && entry.ruleID == resolver.id)
  // A stale revision is a conflict, as for any rule.
  #expect(
    try await service.send(
      .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: true)), as: person)
      == .failure(.revisionConflict(current: 2)))
  guard
    let (again, _) = applied(
      try await service.send(
        .updateRule(id: resolver.id, ifRevision: 2, set: RuleUpdate(enabled: true)), as: person))
  else {
    Issue.record("The switch back on was refused")
    return
  }
  #expect(again.revision == 3 && again.enabled)
  #expect(try await builtInRules(service).last?.revision == 1)
}

/// Nothing but the switch can change: not removing, not a new definition, lifetime or notes, and
/// no rule of the person's can repeat a built-in rule's definition.
@Test func onlyTheSwitchChanges() async throws {
  let service = ServiceUnderTest(builtIn: testBuiltIns)
  let before = try await service.rules()
  let changes: [ControlRequest] = [
    .removeRule(id: resolver.id, ifRevision: 1),
    .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(notes: "Mine")),
    .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(lifetime: .untilQuit)),
    .updateRule(
      id: resolver.id, ifRevision: 1,
      set: RuleUpdate(definition: sampleDefinition(action: .allow))),
    .updateRule(
      id: resolver.id, ifRevision: 1, set: RuleUpdate(definition: clock.definition)),
  ]
  for change in changes {
    guard case .failure(.invalidRequest) = try await service.send(change, as: .admin) else {
      Issue.record("\(change) was not refused")
      continue
    }
  }
  #expect(
    try await service.send(
      .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: true)), as: person)
      == .failure(
        .invalidRequest(reason: "set changes nothing: the rule already has what it names")))
  #expect(
    try await service.send(
      .addRule(NewRule(definition: resolver.definition, lifetime: .forever)), as: person)
      == .failure(.alreadyExists(ruleID: resolver.id)))
  #expect(try await service.rules() == before)
}

/// The switches are kept: a service started on the same store has the rule off, at the same
/// revision. A switch for a rule a release no longer ships is dropped, and a rule new in a
/// release is on.
@Test func switchesSurviveARestart() async throws {
  let contents = TestStoreContents(StoredPolicy())
  func started(_ table: BuiltInRules) throws -> ServiceUnderTest {
    try ServiceUnderTest(builtIn: table, contents: contents)
  }
  let first = try started(testBuiltIns)
  _ = try await first.send(
    .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: person)
  let stored = try #require(contents.current.policy.builtInSwitches)
  #expect(
    stored.version == 1 && stored.switches == [resolver.id: BuiltInSwitch(enabled: false, count: 1)]
  )

  let restarted = try await builtInRules(try started(testBuiltIns))
  #expect(restarted.map(\.enabled) == [false, true] && restarted.map(\.revision) == [2, 1])

  let smaller = BuiltInRules(version: 2, table: [clock])
  let rest = try await builtInRules(try started(smaller))
  #expect(rest.map(\.id) == [clock.id] && rest.map(\.enabled) == [true])
  _ = try await started(smaller).send(
    .updateRule(id: clock.id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: person)
  #expect(contents.current.policy.builtInSwitches?.switches.keys.contains(resolver.id) == false)
}

/// A service that cannot read its store still has every built-in rule, on: they are in the
/// product, not in the file.
@Test func aDegradedServiceStillHasThem() async throws {
  let contents = TestStoreContents(
    StoredPolicy(
      builtInSwitches: BuiltInSwitches(
        version: 1, switches: [resolver.id: BuiltInSwitch(enabled: false, count: 4)])))
  let service = PolicyService(
    state: PolicyState(
      rules: [], builtIn: testBuiltIns, filter: .running, mode: .silentDeny,
      extensionHealth: .healthy, productVersion: "0.1.0"),
    store: UnloadableTestStore(.unreadable(reason: "damaged"), holding: contents))
  let reply = await service.handle(
    try JSONEncoder().encode(RequestEnvelope(.listRules(RuleQuery()))),
    caller: Caller(role: .reader, name: "reader"))
  let rules = try JSONDecoder().decode(ResponseEnvelope.self, from: reply).result
  guard case .success(.rules(let listed)) = rules else {
    Issue.record("No rules listed")
    return
  }
  #expect(listed.map(\.enabled) == [true, true] && listed.map(\.revision) == [1, 1])
}

/// The filter decides from them from the first publication on, and again when one is switched.
@Test func thePublishedPolicyHoldsThem() async throws {
  let published = PublishedPolicies()
  let service = PolicyService(
    state: PolicyState(
      rules: [], builtIn: testBuiltIns, filter: .running, mode: .silentDeny,
      extensionHealth: .healthy, productVersion: "0.1.0"),
    now: { start }, publish: { published.record($0) })
  let attempt = ConnectionAttempt(
    process: ProcessIdentity(codeID: CodeID("apple/com.example.resolver")!, path: nil),
    owner: .system, remoteHostname: "dns.example.net", port: 53, protocol: .udp,
    direction: .outgoing)
  #expect(published.all.map { $0.snapshot.evaluate(attempt, at: start).verdict } == [.allow])
  _ = await service.handle(
    try JSONEncoder().encode(
      RequestEnvelope(
        .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: false)))),
    caller: person)
  #expect(
    published.all.map { $0.snapshot.evaluate(attempt, at: start).verdict } == [.allow, .deny])
}

private final class PublishedPolicies: Sendable {
  private let received = Mutex<[PolicyPublication]>([])
  var all: [PolicyPublication] { received.withLock { $0 } }
  func record(_ publication: PolicyPublication) { received.withLock { $0.append(publication) } }
}
