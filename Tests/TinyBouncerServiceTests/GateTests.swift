import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

// `AuthorizedChange` has a `fileprivate` initializer in PolicyGate.swift, so only `authorize` can
// make one and every change `PolicyState.apply` makes went through the gate. These tests can only
// get one from `authorize`, as any other code must.

private let state = PolicyState(
  rules: [], filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "0.1.0")

private func addRule(_ action: RuleAction) -> PolicyChange {
  .addRule(NewRule(definition: sampleDefinition(action: action)))
}

/// Only a deny rule is shown to tighten; allow and ask can lift a verdict.
@Test(arguments: [
  (RuleAction.deny, ChangeEffect.tightening), (.allow, .widening), (.ask, .widening),
])
func onlyAddingADenyRuleTightens(action: RuleAction, expected: ChangeEffect) {
  #expect(effect(of: addRule(action), on: state) == expected)
}

/// Only removing an allow rule is shown to tighten: without it, a lower-ranked rule or the mode
/// decides, which is never more open than allow. A deny or ask rule may be what holds traffic
/// back. A rule that is not there, or not at the revision named, is not classified.
@Test(arguments: [
  (RuleAction.allow, 2, ChangeEffect.tightening), (.deny, 2, .widening), (.ask, 2, .widening),
  (.allow, 1, .widening), (.allow, 3, .widening),
])
func onlyRemovingAnAllowRuleTightens(action: RuleAction, revision: Int, expected: ChangeEffect) {
  let rule = Rule(
    id: UUID(), revision: 2, definition: sampleDefinition(action: action), lifetime: .forever,
    enabled: true, origin: .user, createdBy: "person", createdAt: Date(timeIntervalSince1970: 0))
  let state = PolicyState(
    rules: [rule], filter: .running, mode: .silentAllow, extensionHealth: .healthy,
    productVersion: "0.1.0")
  #expect(effect(of: .removeRule(id: rule.id, ifRevision: revision), on: state) == expected)
  #expect(effect(of: .removeRule(id: UUID(), ifRevision: 2), on: state) == .widening)
}

/// What the gate decides, cell by cell: the role asking and whether the change tightens.
private enum Expected: Equatable {
  case apply(origin: RuleOrigin)
  case propose
  case refuse(CallerRole)
}

private let table: [CallerRole: (tightening: Expected, widening: Expected)] = [
  .reader: (.refuse(.agent), .refuse(.agent)),
  .agent: (.apply(origin: .agent), .propose),
  .operator: (.apply(origin: .agent), .propose),
  .editor: (.apply(origin: .user), .apply(origin: .user)),
  .admin: (.apply(origin: .user), .apply(origin: .user)),
]

@Test func everyRoleHasADecidedRow() {
  #expect(Set(table.keys) == Set(CallerRole.allCases))
}

@Test(arguments: CallerRole.allCases, [RuleAction.deny, .allow])
func gateDecidesByRoleAndEffect(role: CallerRole, action: RuleAction) throws {
  let change = addRule(action)
  let requester = Caller(role: role, name: "caller-\(role)")
  let row = try #require(table[role])
  let expected = effect(of: change, on: state) == .tightening ? row.tightening : row.widening
  let decided: Expected =
    switch authorize(change, authority: role, requester: requester, on: state) {
    case .apply(let authorized):
      {
        #expect(authorized.change == change)
        #expect(authorized.createdBy == requester.name)
        return .apply(origin: authorized.origin)
      }()
    case .propose: .propose
    case .refuse(let required): .refuse(required)
    }
  #expect(decided == expected)
}

/// A person approving a proposal lends their authority, not their name: the rule keeps the
/// provenance of the caller that asked.
@Test(arguments: [CallerRole.editor, .admin])
func approvalKeepsTheRequestersProvenance(approver: CallerRole) throws {
  let requester = Caller(role: .agent, name: "example-agent")
  guard
    case .apply(let authorized) = authorize(
      addRule(.allow), authority: approver, requester: requester, on: state)
  else {
    Issue.record("\(approver) could not approve a widening change")
    return
  }
  #expect(authorized.origin == .agent)
  #expect(authorized.createdBy == "example-agent")
}
