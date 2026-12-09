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
