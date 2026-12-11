import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let now = TestClock.start
private let agent = Caller(role: .agent, name: "agent", session: TestIDs.id(3201))
private let operatorCaller = Caller(role: .operator, name: "cli", session: TestIDs.id(3202))
private let person = Caller(role: .editor, name: "person", session: TestIDs.id(3203))
private let admin = Caller(role: .admin, name: "app", session: TestIDs.id(3204))
private let reader = Caller(role: .reader, name: "reader", session: TestIDs.id(3205))

private func narrow(
  _ host: String = "api.example.com", change: (inout RuleDefinition) -> Void = { _ in }
) -> RuleDefinition {
  var definition = sampleDefinition(action: .allow, remote: .host(DNSName(host)))
  change(&definition)
  return definition
}

private func add(
  _ definition: RuleDefinition, lifetime: RuleLifetime? = nil, seconds: TimeInterval = 600
) -> PolicyChange {
  .addRule(NewRule(definition: definition, lifetime: lifetime ?? .until(now + seconds)))
}

private func state(
  _ setting: AgentNarrowAllow, rules: [Rule] = []
) -> PolicyState {
  PolicyState(
    rules: rules, filter: .running, mode: .silentDeny, agentNarrowAllow: setting,
    extensionHealth: .healthy, productVersion: "0.1.0")
}

private func outcome(of authorization: Authorization<AuthorizedChange>) -> String {
  switch authorization {
  case .apply(let authorized): authorized.reason == nil ? "apply" : "applyNarrow"
  case .propose: "propose"
  case .refuse: "refuse"
  case .protectedRule: "protected"
  }
}

private struct GateCase: Sendable, CustomTestStringConvertible {
  let name: String
  let setting: AgentNarrowAllow
  let caller: Caller
  let change: PolicyChange
  let expected: String
  var testDescription: String { name }
}

/// The gate: the setting off or on, a narrow rule or not, and each role. Below editor and with
/// the setting on, a narrow allow is made at once and marked; everything else is as before. The
/// setting changes nothing for editor and admin, who make every change, or for a reader.
/// Checked by hand to fail when the setting is not looked at, when the role is not, and when the
/// narrowness is not.
@Test(arguments: [
  GateCase(
    name: "off, agent, narrow", setting: .off, caller: agent, change: add(narrow()),
    expected: "propose"),
  GateCase(
    name: "on, agent, narrow", setting: .on, caller: agent, change: add(narrow()),
    expected: "applyNarrow"),
  GateCase(
    name: "on, operator, narrow", setting: .on, caller: operatorCaller, change: add(narrow()),
    expected: "applyNarrow"),
  GateCase(
    name: "off, editor, narrow", setting: .off, caller: person, change: add(narrow()),
    expected: "apply"),
  GateCase(
    name: "on, editor, narrow", setting: .on, caller: person, change: add(narrow()),
    expected: "apply"),
  GateCase(
    name: "on, admin, narrow", setting: .on, caller: admin, change: add(narrow()),
    expected: "apply"),
  GateCase(
    name: "on, reader, narrow", setting: .on, caller: reader, change: add(narrow()),
    expected: "refuse"),
  GateCase(
    name: "on, agent, a domain", setting: .on, caller: agent,
    change: add(narrow { $0.remote = .domain("example.com") }), expected: "propose"),
  GateCase(
    name: "on, agent, any port", setting: .on, caller: agent,
    change: add(narrow { $0.ports = .any }), expected: "propose"),
  GateCase(
    name: "on, agent, any program", setting: .on, caller: agent,
    change: add(narrow { $0.process = .any }), expected: "propose"),
  GateCase(
    name: "on, agent, high priority", setting: .on, caller: agent,
    change: add(narrow { $0.priority = .high }), expected: "propose"),
  GateCase(
    name: "on, agent, forever", setting: .on, caller: agent,
    change: add(narrow(), lifetime: .forever), expected: "propose"),
  GateCase(
    name: "on, agent, an hour", setting: .on, caller: agent, change: add(narrow(), seconds: 3600),
    expected: "applyNarrow"),
  GateCase(
    name: "on, agent, an hour and a second", setting: .on, caller: agent,
    change: add(narrow(), seconds: 3601), expected: "propose"),
  GateCase(
    name: "on, agent, a deny rule", setting: .on, caller: agent,
    change: add(narrow { $0.action = .deny }), expected: "apply"),
  GateCase(
    name: "on, agent, an ask rule", setting: .on, caller: agent,
    change: add(narrow { $0.action = .ask }), expected: "propose"),
])
private func theGateDecides(_ test: GateCase) {
  let result = authorize(
    test.change, authority: test.caller.role, requester: test.caller, on: state(test.setting),
    at: now)
  #expect(outcome(of: result) == test.expected)
}

/// Without a clock the path is closed, whatever the setting.
@Test func withoutAClockNothingIsNarrow() {
  let result = authorize(add(narrow()), authority: .agent, requester: agent, on: state(.on))
  #expect(outcome(of: result) == "propose")
}

/// A person approving a proposal acts on the person's authority and the rule keeps the agent's
/// provenance, but it is not a narrow allow made on its own: no reason.
@Test func anApprovalIsNotANarrowAllow() {
  let result = authorize(
    add(narrow()), authority: .editor, requester: agent, on: state(.on), at: now)
  #expect(outcome(of: result) == "apply")
}

/// The batch form never takes the path: an import or a proposal of several changes waits.
@Test func severalChangesStillWait() {
  let result = authorize(
    [add(narrow("a.example.com")), add(narrow("b.example.com"))], authority: .agent,
    requester: agent, on: state(.on))
  guard case .propose = result else {
    Issue.record("Expected a proposal")
    return
  }
}

private func definitionRule(
  _ definition: RuleDefinition, origin: RuleOrigin = .user, createdBy: String = "person",
  id: Int = 1, enabled: Bool = true
) -> Rule {
  Rule(
    id: TestIDs.id(id), revision: 1, definition: definition, lifetime: .forever,
    enabled: enabled, origin: origin, createdBy: createdBy, createdAt: now)
}

/// A rule in force that denies or asks and covers the one connection the narrow allow lets through
/// holds it back, whatever it ranks: the narrow rule would otherwise beat a broad deny.
@Test(arguments: [
  (RuleAction.deny, RemoteMatch.domain("example.com"), true, "propose"),
  (.deny, .any, true, "propose"),
  (.ask, .domain("example.com"), true, "propose"),
  (.deny, .domain("example.net"), true, "applyNarrow"),
  (.deny, .domain("example.com"), false, "applyNarrow"),
  (.allow, .domain("example.com"), true, "applyNarrow"),
])
private func aDenyOrAskThatCoversItHoldsItBack(
  action: RuleAction, remote: RemoteMatch, enabled: Bool, expected: String
) {
  let existing = definitionRule(
    RuleDefinition(
      process: .any, owner: .anyone, remote: remote, ports: .any, protocol: .any,
      direction: .both, action: action, priority: .normal), enabled: enabled)
  let result = authorize(
    add(narrow()), authority: .agent, requester: agent, on: state(.on, rules: [existing]),
    at: now)
  #expect(outcome(of: result) == expected)
}

/// Updates: an agent's own rule may become another narrow allow; a person's rule, or a result
/// that is not narrow, waits. Removing is not covered.
@Test func updatesAreCoveredOnlyForTheAgentsOwnRules() {
  let own = definitionRule(narrow(), origin: .agent, createdBy: "agent")
  let persons = definitionRule(narrow("other.example.com"), id: 2)
  let otherAgents = definitionRule(
    narrow("third.example.com"), origin: .agent, createdBy: "another", id: 3)
  let rules = [own, persons, otherAgents]
  func update(_ rule: Rule, _ set: RuleUpdate) -> String {
    outcome(
      of: authorize(
        .updateRule(id: rule.id, ifRevision: 1, set: set), authority: .agent, requester: agent,
        on: state(.on, rules: rules), at: now))
  }
  let later = RuleUpdate(lifetime: .until(now + 1800))
  #expect(update(own, later) == "applyNarrow")
  #expect(update(own, RuleUpdate(lifetime: .until(now + 7200))) == "propose")
  #expect(update(own, RuleUpdate(lifetime: .forever)) == "propose")
  var wider = narrow()
  wider.remote = .domain("example.com")
  #expect(update(own, RuleUpdate(definition: wider, lifetime: .until(now + 600))) == "propose")
  #expect(update(persons, later) == "propose")
  #expect(update(otherAgents, later) == "propose")
  #expect(
    outcome(
      of: authorize(
        .updateRule(id: own.id, ifRevision: 9, set: later), authority: .agent, requester: agent,
        on: state(.on, rules: rules), at: now)) == "propose")
}

/// Removing and disabling are unchanged: tightening, made at once with no reason.
@Test func removingIsUnchanged() {
  let persons = definitionRule(narrow(), id: 2)
  let result = authorize(
    .removeRule(id: persons.id, ifRevision: 1), authority: .agent, requester: agent,
    on: state(.on, rules: [persons]), at: now)
  #expect(outcome(of: result) == "apply")
}

// MARK: Through the service

private func outcomeOf(_ result: Result<ControlResponse, ControlError>) throws -> ChangeOutcome {
  guard case .success(.change(let outcome)) = result else { throw ControlError.undecodableAnswer }
  return outcome
}

private func entries(of service: ServiceUnderTest) async throws -> [AuditEntry] {
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery()), as: .reader)
  else { throw ControlError.undecodableAnswer }
  return entries
}

/// End to end: with the setting on, a narrow allow from the MCP server is a rule at once, the
/// agent's, with the clock the service holds; the audit entry names the reason and the agent, and a
/// wider one is a proposal as before.
@Test func aNarrowAllowIsMadeAtOnceAndAudited() async throws {
  let service = ServiceUnderTest(agentNarrowAllow: .on)
  let mcp = Caller(
    role: .agent, identity: CallerIdentity(kind: .mcp, name: "mcp", session: TestIDs.id(3210)))
  let end = Date(timeIntervalSince1970: 1_790_003_600)
  let applied = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow(), lifetime: .until(end))), as: mcp))
  #expect(applied.status == .known(.applied))
  let rule = try #require(applied.rule)
  #expect(rule.origin == .agent && rule.createdBy == "mcp")
  #expect(rule.lifetime == .until(end))
  #expect(try await service.rules().contains { $0.id == rule.id })

  let entry = try #require(try await entries(of: service).first)
  #expect(entry.id == applied.auditID)
  #expect(entry.action == .known(.addRule) && entry.result == .known(.applied))
  #expect(entry.reason == .known(.narrowAgentAllow))
  #expect(entry.actor.identity.name == "mcp" && entry.actor.role == .known(.agent))
  #expect(entry.after == rule)

  let wide = try outcomeOf(
    try await service.send(
      .addRule(
        NewRule(
          definition: narrow("example.org") { $0.ports = .any }, lifetime: .until(end))), as: mcp))
  #expect(wide.status == .known(.proposed))
  let late = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow("late.example.org"), lifetime: .until(end + 1))),
      as: mcp))
  #expect(late.status == .known(.proposed))
  #expect(
    try await service.send(
      .addRule(NewRule(definition: narrow("dry.example.org"), lifetime: .until(end)), dryRun: true),
      as: mcp) == .success(.change(.wouldApply(.widening))))
}

/// The clock is the service's: the same request at two times lands either side of the hour.
@Test func theHourIsCountedFromTheServicesClock() async throws {
  let service = ServiceUnderTest(agentNarrowAllow: .on)
  let end = Date(timeIntervalSince1970: 1_790_003_600)
  service.clock.advance(by: 30)
  let late = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow(), lifetime: .until(end))), as: agent))
  #expect(late.status == .known(.applied))
  service.clock.set(TestClock.start - 600)
  let early = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow("other.example.com"), lifetime: .until(end))), as: agent))
  #expect(early.status == .known(.proposed))
}

/// With the setting off, as it is by default, the same request waits for a person.
@Test func offItIsAProposal() async throws {
  let service = ServiceUnderTest()
  let result = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow(), lifetime: .until(TestClock.start + 600))), as: agent))
  #expect(result.status == .known(.proposed))
  #expect(try await service.rules().isEmpty)
}

/// A person turning it off ends it at once, and the write limit still counts every narrow allow.
@Test func theWriteLimitStillApplies() async throws {
  let service = ServiceUnderTest(agentNarrowAllow: .on)
  for number in 0..<30 {
    let result = try outcomeOf(
      try await service.send(
        .addRule(
          NewRule(
            definition: narrow("h\(number).example.com"), lifetime: .until(TestClock.start + 600))),
        as: agent))
    #expect(result.status == .known(.applied))
  }
  guard
    case .failure(.rateLimited) = try await service.send(
      .addRule(
        NewRule(definition: narrow("one-more.example.com"), lifetime: .until(TestClock.start + 600))
      ),
      as: agent)
  else {
    Issue.record("The thirty-first write was not limited")
    return
  }
}

/// A rule a person's deny covers is not made on the agent's say-so.
@Test func aPersonsDenyHoldsItBackThroughTheService() async throws {
  let service = ServiceUnderTest(agentNarrowAllow: .on)
  _ = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: sampleDefinition(action: .deny))), as: person))
  let result = try outcomeOf(
    try await service.send(
      .addRule(NewRule(definition: narrow(), lifetime: .until(TestClock.start + 600))), as: agent))
  #expect(result.status == .known(.proposed))
}

/// What the deny names that the narrow allow does not pin down still holds it back: an allow for an
/// address against a deny for a name, an allow by code ID against a deny by path or through a
/// helper, and a deny that an expired lifetime or another program does not reach does not.
@Test func aDenyAboutWhatTheAllowDoesNotPinDownHoldsItBack() {
  func result(_ existing: RuleDefinition, allow: RuleDefinition, ends: RuleLifetime = .forever)
    -> String
  {
    var rule = definitionRule(existing)
    rule.lifetime = ends
    return outcome(
      of: authorize(
        add(allow), authority: .agent, requester: agent, on: state(.on, rules: [rule]), at: now))
  }
  func deny(_ change: (inout RuleDefinition) -> Void) -> RuleDefinition {
    var definition = RuleDefinition(
      process: .any, owner: .anyone, remote: .any, ports: .any, protocol: .any, direction: .both,
      action: .deny, priority: .normal)
    change(&definition)
    return definition
  }
  let byAddress = narrow { $0.remote = .ip(IPRange("192.0.2.7")!) }
  #expect(result(deny { $0.remote = .domain("example.com") }, allow: byAddress) == "propose")
  #expect(result(deny { $0.remote = .host("api.example.com") }, allow: byAddress) == "propose")
  #expect(result(deny { $0.process = .path("/usr/bin/curl") }, allow: narrow()) == "propose")
  #expect(
    result(deny { $0.via = .codeID(CodeID("ABCDE12345/com.example.helper")!) }, allow: narrow())
      == "propose")
  #expect(
    result(
      deny { $0.process = .codeID(CodeID("ABCDE12345/com.example.other")!) }, allow: narrow())
      == "applyNarrow")
  #expect(result(deny { $0.remote = .domain("example.net") }, allow: byAddress) == "propose")
  #expect(
    result(deny { $0.remote = .ip(IPRange("198.51.100.0/24")!) }, allow: byAddress)
      == "applyNarrow")
  // A deny that has ended holds nothing back.
  #expect(
    result(deny { _ in }, allow: narrow(), ends: .until(now - 1)) == "applyNarrow")
}
