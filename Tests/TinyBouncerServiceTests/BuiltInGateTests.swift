import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let resolver = testBuiltIns.table[0]
private let state = PolicyState(
  rules: [], builtIn: testBuiltIns, filter: .running, mode: .alert, extensionHealth: .healthy,
  productVersion: "0.1.0")

private func decide(_ change: PolicyChange, as role: CallerRole) -> String {
  switch authorize(
    change, authority: role, requester: Caller(role: role, name: "caller-\(role)"), on: state)
  {
  case .apply: "apply"
  case .propose: "propose"
  case .refuse(let required): "refuse \(required)"
  case .protectedRule: "protected"
  }
}

private let switchOff = PolicyChange.updateRule(
  id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: false))

/// Removing a built-in allow rule tightens, so the effect alone would let an agent apply it at
/// once. It is protected for everyone instead, the editor and the admin included.
@Test(arguments: CallerRole.allCases.filter { $0 >= .agent })
func aBuiltInRuleCannotBeRemovedByAnyone(role: CallerRole) {
  let removal = PolicyChange.removeRule(id: resolver.id, ifRevision: 1)
  #expect(effect(of: removal, on: state) == .tightening)
  #expect(decide(removal, as: role) == "protected")
}

/// Nor can it be given another definition, lifetime or notes, however the update is spelled; a
/// reader is not told it is protected.
@Test(arguments: [
  RuleUpdate(definition: sampleDefinition(action: .allow)), RuleUpdate(lifetime: .untilQuit),
  RuleUpdate(notes: "Mine"), RuleUpdate(enabled: false, notes: "Mine"),
])
func nothingButTheSwitchChanges(set: RuleUpdate) {
  let change = PolicyChange.updateRule(id: resolver.id, ifRevision: 1, set: set)
  for role in CallerRole.allCases where role >= .agent {
    #expect(decide(change, as: role) == "protected", "\(role)")
  }
}

/// Switching needs an editor. Below it the caller is refused, not given a proposal, though the
/// effect of switching an allow rule off tightens and an agent could otherwise do it at once.
@Test func switchingNeedsAnEditor() {
  #expect(effect(of: switchOff, on: state) == .tightening)
  #expect(decide(switchOff, as: .reader) == "refuse editor")
  #expect(decide(switchOff, as: .agent) == "refuse editor")
  #expect(decide(switchOff, as: .operator) == "refuse editor")
  #expect(decide(switchOff, as: .editor) == "apply")
  #expect(decide(switchOff, as: .admin) == "apply")
  let on = PolicyChange.updateRule(
    id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: true))
  #expect(decide(on, as: .agent) == "refuse editor")
}

/// A new deny rule tightens, and a `high` one with a built-in rule's own criteria would tie it and
/// win on "deny beats allow". Below editor every rule of priority `high` waits for a person, deny
/// or not; a `normal` one is still made at once, and cannot outrank the built-in rule.
@Test func aHighDenyBelowEditorIsProposed() throws {
  var definition = resolver.definition
  definition.action = .deny
  let high = PolicyChange.addRule(NewRule(definition: definition))
  #expect(effect(of: high, on: state) == .tightening)
  for role in [CallerRole.agent, .operator] {
    #expect(decide(high, as: role) == "propose", "\(role)")
  }
  #expect(decide(high, as: .editor) == "apply")
  definition.priority = .normal
  let normal = PolicyChange.addRule(NewRule(definition: definition))
  #expect(decide(normal, as: .agent) == "apply")

  // The built-in rule still decides the connection the normal deny covers.
  let snapshot = PolicySnapshot(
    rules: state.allRules + [
      Rule(
        id: UUID(), definition: definition, lifetime: .forever, enabled: true, origin: .agent,
        createdBy: "agent", createdAt: Date(timeIntervalSince1970: 0))
    ], activeProfile: nil, mode: .alert, filter: .running, generation: 0)
  let attempt = ConnectionAttempt(
    process: ProcessIdentity(codeID: CodeID("apple/com.example.resolver")!, path: nil),
    owner: .system, remoteHostname: "dns.example.net", port: 53, protocol: .udp,
    direction: .outgoing)
  #expect(snapshot.evaluate(attempt, at: Date(timeIntervalSince1970: 1)).verdict == .allow)
}

/// An update that leaves a rule of priority `high` in force, such as enabling a high deny rule or
/// turning a high allow rule into a deny, waits for a person below editor; disabling one does not.
@Test func updatesThatLeaveAHighRuleInForceAreProposed() {
  func high(_ action: RuleAction, enabled: Bool) -> Rule {
    var definition = sampleDefinition(action: action, remote: .host("h.example.com"))
    definition.priority = .high
    return Rule(
      id: TestIDs.id(70), definition: definition, lifetime: .forever, enabled: enabled,
      origin: .user, createdBy: "person", createdAt: Date(timeIntervalSince1970: 0))
  }
  func decide(_ rule: Rule, _ set: RuleUpdate) -> String {
    let state = PolicyState(
      rules: [rule], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0")
    let change = PolicyChange.updateRule(id: rule.id, ifRevision: 1, set: set)
    let agent = Caller(role: .agent, name: "example-agent")
    switch authorize(change, authority: .agent, requester: agent, on: state) {
    case .apply: return "apply"
    case .propose: return "propose"
    case .refuse, .protectedRule: return "refuse"
    }
  }
  var deny = sampleDefinition(action: .deny, remote: .host("h.example.com"))
  deny.priority = .high
  #expect(decide(high(.deny, enabled: false), RuleUpdate(enabled: true)) == "propose")
  #expect(decide(high(.allow, enabled: true), RuleUpdate(definition: deny)) == "propose")
  #expect(decide(high(.allow, enabled: true), RuleUpdate(enabled: false)) == "apply")
}

/// Through the service, an agent's attempts are answered as the gate decides: the removal is
/// `invalidRequest` and changes nothing, the switch is `notPermitted` and recorded as refused, and
/// a high deny is filed as a proposal.
@Test func theServiceAnswersAnAgentAsTheGateDecides() async throws {
  let service = ServiceUnderTest(builtIn: testBuiltIns)
  let agent = Caller(role: .agent, name: "example-agent")
  guard
    case .failure(.invalidRequest) = try await service.send(
      .removeRule(id: resolver.id, ifRevision: 1), as: agent)
  else {
    Issue.record("An agent removed a built-in rule")
    return
  }
  #expect(
    try await service.send(
      .updateRule(id: resolver.id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: agent)
      == .failure(.notPermitted(requiredRole: .known(.editor))))
  var definition = resolver.definition
  definition.action = .deny
  guard
    case .success(.change(let outcome)) = try await service.send(
      .addRule(NewRule(definition: definition), rationale: "Block it"), as: agent)
  else { return }
  #expect(outcome.status == .known(.proposed))
  let rules = try await service.rules()
  #expect(rules.count == testBuiltIns.table.count && rules.allSatisfy { $0.origin == .builtIn })
  #expect(rules.allSatisfy { $0.enabled && $0.revision == 1 })
}
