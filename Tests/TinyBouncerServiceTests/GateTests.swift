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

/// The mode decides what no rule covers and what an ask rule covers outside alert; only a move
/// toward silentDeny lets less through. The mode the firewall has already is not a tightening
/// change either: the request path refuses it before the gate.
@Test(arguments: modeMoves)
func onlyAMoveTowardSilentDenyTightens(move: ModeMove) {
  let state = PolicyState(
    rules: [], filter: .running, mode: move.from, extensionHealth: .healthy,
    productVersion: "0.1.0")
  #expect(effect(of: .setMode(move.to), on: state) == move.effect)
  #expect(effect(of: .setMode(move.from), on: state) == .widening)
}

/// A pause lets everything through, so it is widening whatever the filter is doing, even when it
/// would end a longer pause sooner. Only resuming a paused filter tightens; a filter that is not
/// paused is not classified, as the request path refuses resuming it.
@Test(arguments: [
  (FilterState.running, ChangeEffect.widening, ChangeEffect.widening),
  (.paused(until: Date(timeIntervalSince1970: 1_790_003_600)), .widening, .tightening),
  (.off, .widening, .widening),
])
func onlyResumingAPausedFilterTightens(
  filter: FilterState, pause: ChangeEffect, resume: ChangeEffect
) {
  let state = PolicyState(
    rules: [], filter: filter, mode: .alert, extensionHealth: .healthy, productVersion: "0.1.0")
  for minutes in [1, 60, PolicyChange.maximumPauseMinutes] {
    #expect(effect(of: .pauseFilter(minutes: minutes), on: state) == pause)
  }
  #expect(effect(of: .resumeFilter, on: state) == resume)
}

/// One row of the update table: the rule as it is and what the update sets on it.
struct UpdateCase: Sendable, CustomTestStringConvertible {
  let name: String
  let action: RuleAction
  let enabled: Bool
  let set: RuleUpdate
  let expected: ChangeEffect

  var testDescription: String { name }
}

private let later = Date(timeIntervalSince1970: 1_800_000_000)

private func definition(_ action: RuleAction, remote: RemoteMatch = .domain("example.com"))
  -> RuleDefinition
{
  sampleDefinition(action: action, remote: remote)
}

/// Every kind of update the gate is asked to classify, alone and combined. Only four are
/// tightening, each when it is the one thing that changes: disabling an allow rule, enabling a
/// deny rule, and turning an allow or ask rule into a deny rule with every other criterion the
/// same. A key set to the value the rule has already changes nothing and does not count.
let updateCases: [UpdateCase] = [
  .init(
    name: "disable allow", action: .allow, enabled: true, set: RuleUpdate(enabled: false),
    expected: .tightening),
  .init(
    name: "enable deny", action: .deny, enabled: false, set: RuleUpdate(enabled: true),
    expected: .tightening),
  .init(
    name: "allow to deny", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.deny)), expected: .tightening),
  .init(
    name: "ask to deny", action: .ask, enabled: true,
    set: RuleUpdate(definition: definition(.deny)), expected: .tightening),
  .init(
    name: "disabled allow to deny", action: .allow, enabled: false,
    set: RuleUpdate(definition: definition(.deny)), expected: .tightening),
  .init(
    name: "disable allow, same notes", action: .allow, enabled: true,
    set: RuleUpdate(enabled: false, notes: "Made by a person"), expected: .tightening),
  .init(
    name: "disable allow, same definition", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.allow), enabled: false), expected: .tightening),
  // Notes cannot change a verdict, but a person reads them to decide about a rule.
  .init(
    name: "notes only", action: .deny, enabled: true, set: RuleUpdate(notes: "Rewritten"),
    expected: .widening),
  .init(
    name: "disable allow + new notes", action: .allow, enabled: true,
    set: RuleUpdate(enabled: false, notes: "Rewritten"), expected: .widening),
  .init(
    name: "disable allow + new definition", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.deny, remote: .any), enabled: false),
    expected: .widening),
  .init(
    name: "disable allow + to deny", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.deny), enabled: false), expected: .widening),
  .init(
    name: "enable deny + new lifetime", action: .deny, enabled: false,
    set: RuleUpdate(lifetime: .until(later), enabled: true), expected: .widening),
  .init(
    name: "enable allow", action: .allow, enabled: false, set: RuleUpdate(enabled: true),
    expected: .widening),
  .init(
    name: "disable deny", action: .deny, enabled: true, set: RuleUpdate(enabled: false),
    expected: .widening),
  .init(
    name: "enable ask", action: .ask, enabled: false, set: RuleUpdate(enabled: true),
    expected: .widening),
  .init(
    name: "disable ask", action: .ask, enabled: true, set: RuleUpdate(enabled: false),
    expected: .widening),
  .init(
    name: "deny to allow", action: .deny, enabled: true,
    set: RuleUpdate(definition: definition(.allow)), expected: .widening),
  .init(
    name: "deny to ask", action: .deny, enabled: true,
    set: RuleUpdate(definition: definition(.ask)), expected: .widening),
  .init(
    name: "allow to ask", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.ask)), expected: .widening),
  .init(
    name: "deny to deny elsewhere", action: .deny, enabled: true,
    set: RuleUpdate(definition: definition(.deny, remote: .host("other.example.com"))),
    expected: .widening),
  .init(
    name: "allow to deny elsewhere", action: .allow, enabled: true,
    set: RuleUpdate(definition: definition(.deny, remote: .any)), expected: .widening),
  .init(
    name: "shorten allow lifetime", action: .allow, enabled: true,
    set: RuleUpdate(lifetime: .until(later)), expected: .widening),
  .init(
    name: "lengthen deny lifetime", action: .deny, enabled: true,
    set: RuleUpdate(lifetime: .untilQuit), expected: .widening),
]

@Test(arguments: updateCases)
func onlyFourUpdatesTighten(row: UpdateCase) {
  let rule = Rule(
    id: UUID(), revision: 2, definition: definition(row.action), lifetime: .forever,
    enabled: row.enabled, origin: .user, notes: "Made by a person", createdBy: "person",
    createdAt: Date(timeIntervalSince1970: 0))
  let state = PolicyState(
    rules: [rule], filter: .running, mode: .alert, extensionHealth: .healthy,
    productVersion: "0.1.0")
  #expect(
    effect(of: .updateRule(id: rule.id, ifRevision: 2, set: row.set), on: state) == row.expected)
  // Not at the revision the rule has, or not there at all: not classified.
  #expect(effect(of: .updateRule(id: rule.id, ifRevision: 1, set: row.set), on: state) == .widening)
  #expect(effect(of: .updateRule(id: UUID(), ifRevision: 2, set: row.set), on: state) == .widening)
}

/// What the gate decides, cell by cell: the role asking and whether the change tightens.
private enum Expected: Equatable {
  case apply(origin: RuleOrigin)
  case propose
  case refuse(CallerRole)
  case protectedRule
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
    case .protectedRule: .protectedRule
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

private func addRule(_ action: RuleAction, at host: String) -> PolicyChange {
  .addRule(NewRule(definition: definition(action, remote: .host(DNSName(host)))))
}

/// Several changes made as one are tightening only when there is one that tightens, or only new
/// rules that each do. Anything else waits for a person, even changes that would each tighten
/// alone, such as removing an allow rule and adding a deny rule.
@Test func aBatchTightensOnlyAsNewDenyRules() {
  let allow = Rule(
    id: UUID(), definition: definition(.allow, remote: .any), lifetime: .forever, enabled: true,
    origin: .user, createdBy: "person", createdAt: Date(timeIntervalSince1970: 0))
  let state = PolicyState(
    rules: [allow], filter: .running, mode: .alert, extensionHealth: .healthy,
    productVersion: "0.1.0")
  let removal = PolicyChange.removeRule(id: allow.id, ifRevision: 1)
  let rows: [([PolicyChange], ChangeEffect)] = [
    ([addRule(.deny, at: "a.example")], .tightening),
    ([removal], .tightening),
    ([addRule(.deny, at: "a.example"), addRule(.deny, at: "b.example")], .tightening),
    ([addRule(.deny, at: "a.example"), addRule(.allow, at: "b.example")], .widening),
    ([addRule(.ask, at: "a.example"), addRule(.deny, at: "b.example")], .widening),
    ([removal, addRule(.deny, at: "a.example")], .widening),
    ([.resumeFilter, .setMode(.silentDeny)], .widening),
    ([], .widening),
  ]
  for (changes, expected) in rows {
    #expect(effect(of: changes, on: state) == expected, "\(changes)")
  }
}

/// The gate decides on a batch as one: every change is made, or all of them are filed together,
/// or the caller is refused. The rules keep the provenance of the caller that asked.
@Test(arguments: CallerRole.allCases)
func gateDecidesOnABatchAsOne(role: CallerRole) throws {
  let requester = Caller(role: role, name: "caller-\(role)")
  let row = try #require(table[role])
  let tightening = [addRule(.deny, at: "a.example"), addRule(.deny, at: "b.example")]
  let widening = tightening + [addRule(.allow, at: "c.example")]
  for (changes, expected) in [(tightening, row.tightening), (widening, row.widening)] {
    let decided: Expected =
      switch authorize(changes, authority: role, requester: requester, on: state) {
      case .apply(let authorized):
        {
          #expect(authorized.map(\.change) == changes)
          #expect(authorized.allSatisfy { $0.createdBy == requester.name })
          #expect(Set(authorized.map(\.origin)).count == 1)
          return .apply(origin: authorized[0].origin)
        }()
      case .propose: .propose
      case .refuse(let required): .refuse(required)
      case .protectedRule: .protectedRule
      }
    #expect(decided == expected)
  }
}
