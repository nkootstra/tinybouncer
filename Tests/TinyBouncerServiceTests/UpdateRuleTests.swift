import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)
private let expiresAt = Date(timeIntervalSince1970: 1_790_086_400)

/// A rule a person made, at revision 3, so a request that names revision 1 is out of date.
private func existing(_ action: RuleAction, number: Int = 70, enabled: Bool = true) -> Rule {
  Rule(
    id: TestIDs.id(number), revision: 3,
    definition: sampleDefinition(
      action: action, remote: .host(DNSName("host\(number).example.com"))),
    lifetime: .forever, enabled: enabled, origin: .user, notes: "Made by a person",
    createdBy: "person", createdAt: createdAt)
}

/// An update that is made raises the revision by one and keeps the rule's id, origin, author and
/// date, whoever makes it; `applied` carries the rule as updated.
@Test(arguments: [CallerRole.agent, .operator, .editor, .admin])
func appliedUpdatesRaiseTheRevisionAndKeepTheProvenance(role: CallerRole) async throws {
  let rule = existing(.allow)
  let service = ServiceUnderTest(rules: [rule])
  var expected = rule
  expected.enabled = false
  expected.revision = 4
  #expect(
    try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: false)),
      as: Caller(role: role, name: "caller-\(role)"))
      == .success(.change(.applied(expected, auditID: TestIDs.id(1)))))
  #expect(try await service.rules() == [expected])
}

/// An editor replaces the whole definition and every other field at once; the record keeps who
/// made the rule and when.
@Test func anEditorSetsEveryField() async throws {
  let rule = existing(.deny)
  let service = ServiceUnderTest(rules: [rule])
  let definition = sampleDefinition(action: .allow, remote: .domain("example.org"))
  let until = Date(timeIntervalSince1970: 1_800_000_000.5)
  let set = RuleUpdate(
    definition: definition, lifetime: .until(until), enabled: false, notes: "Rewritten")
  let expected = Rule(
    id: rule.id, revision: 4, definition: definition, lifetime: .until(until), enabled: false,
    origin: .user, notes: "Rewritten", createdBy: "person", createdAt: createdAt)
  #expect(
    try await service.send(.updateRule(id: rule.id, ifRevision: 3, set: set), as: .editor)
      == .success(.change(.applied(expected, auditID: TestIDs.id(1)))))
}

/// A widening update from an agent is filed as a proposal holding exactly the keys it set, and the
/// rule stays as it was; a person's approval makes it, at the next revision.
@Test func wideningUpdatesBelowEditorAreProposed() async throws {
  let rule = existing(.allow, enabled: false)
  let service = ServiceUnderTest(rules: [rule])
  let change = PolicyChange.updateRule(
    id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: true))
  #expect(
    try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: true), rationale: "Needed"),
      as: Caller(role: .agent, name: "example-agent"))
      == .success(
        .change(
          .proposed(
            Proposal(
              id: TestIDs.id(1), changes: [change], rationale: "Needed",
              requestedBy: "example-agent", status: .pending, createdAt: createdAt,
              expiresAt: expiresAt), auditID: TestIDs.id(2)))))
  #expect(try await service.rules() == [rule])

  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: TestIDs.id(1)), as: Caller(role: .editor, name: "person"))
  else {
    Issue.record("The update was not approved")
    return
  }
  var expected = rule
  expected.enabled = true
  expected.revision = 4
  #expect(resolution.rules == [expected])
  #expect(try await service.rules() == [expected])
}

/// What makes an update impossible is refused before the gate, dry run or not, for an agent and
/// an admin alike: an empty `set`, an unknown id, another revision, a `set` that changes nothing,
/// and a definition another rule already has.
@Test(arguments: [false, true])
func impossibleUpdatesAreRefused(dryRun: Bool) async throws {
  let rule = existing(.allow)
  let other = existing(.deny, number: 71)
  let service = ServiceUnderTest(rules: [rule, other])
  let cases: [(UUID, Int, RuleUpdate, ControlError)] = [
    (rule.id, 3, RuleUpdate(), .invalidRequest(reason: "set names nothing to change")),
    (TestIDs.id(99), 3, RuleUpdate(enabled: false), .notFound),
    (rule.id, 2, RuleUpdate(enabled: false), .revisionConflict(current: 3)),
    (rule.id, 4, RuleUpdate(enabled: false), .revisionConflict(current: 3)),
    (
      rule.id, 3,
      RuleUpdate(
        definition: rule.definition, lifetime: .forever, enabled: true, notes: rule.notes),
      .invalidRequest(reason: "set changes nothing: the rule already has what it names")
    ),
    (rule.id, 3, RuleUpdate(definition: other.definition), .alreadyExists(ruleID: other.id)),
  ]
  for role in [CallerRole.agent, .admin] {
    for (id, revision, set, error) in cases {
      #expect(
        try await service.send(
          .updateRule(id: id, ifRevision: revision, set: set, dryRun: dryRun), as: role)
          == .failure(error))
    }
  }
  #expect(try await service.rules() == [rule, other])
}

/// Notes in an update are capped like those of a new rule, and so is the rationale.
@Test func updateTextIsCapped() async throws {
  let rule = existing(.deny)
  let service = ServiceUnderTest(rules: [rule])
  let notes = String(repeating: "n", count: NewRule.maximumNotesLength)
  #expect(
    try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(notes: notes), dryRun: true),
      as: .editor) == .success(.change(.wouldApply(.widening))))
  #expect(
    try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(notes: notes + "n")), as: .editor)
      == .failure(.invalidRequest(reason: "notes may hold at most 1000 characters")))
  #expect(
    try await service.send(
      .updateRule(
        id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: false),
        rationale: String(repeating: "r", count: 501)), as: .agent)
      == .failure(.invalidRequest(reason: "rationale may hold at most 500 characters")))
}

/// A proposed update whose rule was changed by someone else meanwhile fails approval with the
/// rule's revision now and stays pending; nothing about the rule changes.
@Test func approvalOfAStaleUpdateConflicts() async throws {
  let rule = existing(.deny)
  let service = ServiceUnderTest(rules: [rule])
  let agent = Caller(role: .agent, name: "example-agent")
  let person = Caller(role: .editor, name: "person")
  guard
    case .success(.change(let outcome)) = try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: false)), as: agent),
    let proposal = outcome.proposal
  else {
    Issue.record("Disabling a deny rule was not proposed")
    return
  }
  guard
    case .success(.change(let edited)) = try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(notes: "Edited")), as: person),
    let current = edited.rule
  else {
    Issue.record("The person's edit was not made")
    return
  }
  #expect(
    try await service.send(.approveProposal(id: proposal.id), as: person)
      == .failure(.revisionConflict(current: 4)))
  #expect(try await service.rules() == [current])
  guard
    case .success(.proposal(let read)) = try await service.send(
      .getProposal(id: proposal.id), as: .reader)
  else {
    Issue.record("The proposal is gone")
    return
  }
  #expect(read.status == .known(.pending))
}

/// Only a new definition can duplicate another rule's: an update that leaves the definition as it
/// is goes through even where two rules already share one.
@Test func onlyANewDefinitionCanDuplicate() async throws {
  let rule = existing(.allow)
  var twin = existing(.allow, number: 71, enabled: false)
  twin.definition = rule.definition
  let service = ServiceUnderTest(rules: [rule, twin])
  guard
    case .success(.change(let outcome)) = try await service.send(
      .updateRule(id: rule.id, ifRevision: 3, set: RuleUpdate(enabled: false)), as: .agent)
  else {
    Issue.record("Disabling a rule that shares its definition was refused")
    return
  }
  #expect(outcome.rule?.revision == 4)
}
