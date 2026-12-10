import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = Date(timeIntervalSince1970: 1_790_000_000)
private let agent = Caller(role: .agent, name: "example-agent", session: TestIDs.id(1001))
private let person = Caller(role: .editor, name: "person", session: TestIDs.id(1002))

/// `caller` as an entry records it, with what it claimed.
private func actor(_ caller: Caller, claiming client: ClaimedClient? = nil) -> AuditActor {
  AuditActor(identity: caller.identity, role: caller.role, claimedClient: client)
}

private func rule(_ action: RuleAction, number: Int, enabled: Bool = true) -> Rule {
  Rule(
    id: TestIDs.id(number),
    definition: sampleDefinition(
      action: action, remote: .host(DNSName("host\(number).example.com"))),
    lifetime: .forever, enabled: enabled, origin: .user, createdBy: "person", createdAt: start)
}

private func newRule(_ action: RuleAction, number: Int) -> NewRule {
  NewRule(definition: rule(action, number: number).definition)
}

/// A rules file of the rules `numbers` name, each with `action`.
private func file(_ action: RuleAction, _ numbers: [Int]) -> RulesFile {
  RulesFile(rules: numbers.map { RulesFile.Entry(definition: rule(action, number: $0).definition) })
}

private func entries(of service: ServiceUnderTest, limit: Int = AuditQuery.maximumLimit)
  async throws -> [AuditEntry]
{
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery(limit: limit)), as: .reader)
  else { throw ControlError.undecodableAnswer }
  return entries
}

/// One request and how many audit entries it adds: one for a change made, filed or resolved, and
/// one per change for an approval; none for a dry run, a read, or anything refused before the
/// gate.
private struct Step: CustomStringConvertible {
  let description: String
  let request: ControlRequest
  let caller: Caller
  let added: Int
  /// The `result` of the entries it adds.
  var result: AuditResult = .applied
}

/// Drives every write call through every outcome and counts the entries each adds. An outcome
/// that changes the rules or a proposal without an entry, or records what it should not, fails
/// here. Each change made, filed or resolved is the newest entry, and its answer names it; each
/// records the caller's verified identity, its session included, and what it claimed, if it
/// claimed anything: an entry from a caller that claimed nothing has no `claimedClient` key.
@Test(arguments: [nil, ClaimedClient(name: "Example Agent", version: "3.1")])
func everyWriteOutcomeIsRecordedOnce(claim: ClaimedClient?) async throws {
  let allow = rule(.allow, number: 70)
  let deny = rule(.deny, number: 71)
  let disabledDeny = rule(.deny, number: 72, enabled: false)
  let twoChanges = ProposalRecord(
    id: TestIDs.id(90),
    changes: [.addRule(newRule(.allow, number: 80)), .addRule(newRule(.ask, number: 81))],
    rationale: "Two at once", requester: agent, createdAt: start,
    expiresAt: start + Proposal.lifetime)
  let stale = ProposalRecord(
    id: TestIDs.id(91), changes: [.removeRule(id: deny.id, ifRevision: 7)],
    rationale: "Out of date", requester: agent, createdAt: start,
    expiresAt: start + Proposal.lifetime)
  let toReject = ProposalRecord(
    id: TestIDs.id(92), changes: [.addRule(newRule(.allow, number: 82))], rationale: "No",
    requester: agent, createdAt: start, expiresAt: start + Proposal.lifetime)
  let expiring = ProposalRecord(
    id: TestIDs.id(93), changes: [.addRule(newRule(.allow, number: 83))], rationale: "Late",
    requester: agent, createdAt: start - Proposal.lifetime, expiresAt: start + 1)
  let service = ServiceUnderTest(
    rules: [allow, deny, disabledDeny], proposals: [twoChanges, stale, toReject, expiring])

  let steps: [Step] = [
    // Made, filed, and stopped short of either.
    Step(
      description: "addRule applied", request: .addRule(newRule(.deny, number: 1)), caller: agent,
      added: 1),
    Step(
      description: "addRule proposed", request: .addRule(newRule(.allow, number: 2)),
      caller: agent, added: 1, result: .proposed),
    Step(
      description: "addRule dry run", request: .addRule(newRule(.deny, number: 3), dryRun: true),
      caller: agent, added: 0),
    Step(
      description: "addRule already exists",
      request: .addRule(NewRule(definition: deny.definition)),
      caller: agent, added: 0),
    Step(
      description: "addRule over the notes cap",
      request: .addRule(
        NewRule(
          definition: rule(.deny, number: 4).definition, notes: String(repeating: "n", count: 1001))
      ),
      caller: agent, added: 0),
    Step(
      description: "removeRule applied", request: .removeRule(id: allow.id, ifRevision: 1),
      caller: agent, added: 1),
    Step(
      description: "removeRule proposed", request: .removeRule(id: deny.id, ifRevision: 1),
      caller: agent, added: 1, result: .proposed),
    Step(
      description: "removeRule dry run",
      request: .removeRule(id: deny.id, ifRevision: 1, dryRun: true), caller: person, added: 0),
    Step(
      description: "removeRule not found", request: .removeRule(id: allow.id, ifRevision: 1),
      caller: person, added: 0),
    Step(
      description: "removeRule revision conflict", request: .removeRule(id: deny.id, ifRevision: 2),
      caller: person, added: 0),
    Step(
      description: "updateRule applied",
      request: .updateRule(id: disabledDeny.id, ifRevision: 1, set: RuleUpdate(enabled: true)),
      caller: agent, added: 1),
    Step(
      description: "updateRule proposed",
      request: .updateRule(id: deny.id, ifRevision: 1, set: RuleUpdate(notes: "Rewritten")),
      caller: agent, added: 1, result: .proposed),
    Step(
      description: "updateRule empty",
      request: .updateRule(id: deny.id, ifRevision: 1, set: RuleUpdate()), caller: person,
      added: 0),
    Step(
      description: "updateRule dry run",
      request: .updateRule(
        id: deny.id, ifRevision: 1, set: RuleUpdate(enabled: false), dryRun: true),
      caller: person, added: 0),
    // The mode: made, filed, refused as no change, and stopped short.
    Step(
      description: "setMode applied", request: .setMode(.silentDeny), caller: agent, added: 1),
    Step(
      description: "setMode proposed", request: .setMode(.silentAllow), caller: agent, added: 1,
      result: .proposed),
    Step(
      description: "setMode to the mode it has", request: .setMode(.silentDeny), caller: person,
      added: 0),
    Step(
      description: "setMode dry run", request: .setMode(.silentAllow, dryRun: true),
      caller: person, added: 0),
    // The filter: paused by a person, filed for an agent, resumed, and refused or stopped short.
    Step(
      description: "pauseFilter applied", request: .pauseFilter(minutes: 30), caller: person,
      added: 1),
    Step(
      description: "pauseFilter proposed", request: .pauseFilter(minutes: 60), caller: agent,
      added: 1, result: .proposed),
    Step(
      description: "pauseFilter out of range", request: .pauseFilter(minutes: 0), caller: person,
      added: 0),
    Step(
      description: "resumeFilter dry run", request: .resumeFilter(dryRun: true), caller: agent,
      added: 0),
    Step(description: "resumeFilter applied", request: .resumeFilter(), caller: agent, added: 1),
    Step(
      description: "resumeFilter while running", request: .resumeFilter(), caller: agent,
      added: 0),
    // An import: one entry for all of its rules, made or filed, and none when stopped short.
    Step(
      description: "importRules applied", request: .importRules(file(.deny, [10, 11])),
      caller: agent, added: 1),
    Step(
      description: "importRules proposed",
      request: .importRules(
        RulesFile(rules: file(.deny, [12]).rules + file(.allow, [13]).rules)),
      caller: agent, added: 1, result: .proposed),
    Step(
      description: "importRules dry run", request: .importRules(file(.allow, [14]), dryRun: true),
      caller: agent, added: 0),
    Step(
      description: "importRules with nothing new", request: .importRules(file(.deny, [10, 11])),
      caller: agent, added: 0),
    Step(
      description: "importRules by a reader", request: .importRules(file(.deny, [15])),
      caller: Caller(role: .reader, name: "reader"), added: 0),
    // Refused before the gate for the caller's role.
    Step(
      description: "addRule by a reader", request: .addRule(newRule(.deny, number: 5)),
      caller: Caller(role: .reader, name: "reader"), added: 0),
    Step(
      description: "approval by an agent", request: .approveProposal(id: twoChanges.id),
      caller: agent, added: 0),
    // Resolved: one entry per change approved, one for a rejection.
    Step(
      description: "approval of two changes", request: .approveProposal(id: twoChanges.id),
      caller: person, added: 2),
    Step(
      description: "approval of a stale change", request: .approveProposal(id: stale.id),
      caller: person, added: 0),
    Step(
      description: "rejection", request: .rejectProposal(id: toReject.id), caller: person,
      added: 1, result: .rejected),
    Step(
      description: "rejection again", request: .rejectProposal(id: toReject.id), caller: person,
      added: 0),
    // Reads record nothing.
    Step(description: "read", request: .listRules(RuleQuery()), caller: person, added: 0),
    Step(description: "audit read", request: .listAudit(AuditQuery()), caller: person, added: 0),
  ]
  var count = 0
  for step in steps {
    let result = try await service.send(step.request, as: step.caller, claiming: claim)
    let after = try await entries(of: service)
    #expect(after.count == count + step.added, "\(step)")
    if step.added > 0, let newest = after.first {
      #expect(
        after.prefix(step.added).allSatisfy { $0.actor == actor(step.caller, claiming: claim) },
        "\(step)")
      #expect(after.prefix(step.added).allSatisfy { $0.result == .known(step.result) }, "\(step)")
      #expect(newest.at == TestClock.start.wholeSeconds, "\(step)")
      switch result {
      case .success(.change(let outcome)): #expect(outcome.auditID == newest.id, "\(step)")
      case .success(.imported(let outcome)):
        #expect(outcome.auditID == newest.id, "\(step)")
        #expect(newest.action == .known(.importRules), "\(step)")
        #expect(newest.added == outcome.added && newest.skipped == outcome.skipped, "\(step)")
      case .success(.resolution(let resolution)):
        // An approval names the entry of its first change; the second follows it.
        #expect(resolution.auditID == after[step.added - 1].id, "\(step)")
      default: Issue.record("\(step) answered \(result)")
      }
    }
    count = after.count
  }

  // As the client sees it on the wire: the claim under its own key, or no key at all.
  let wire = String(
    decoding: try await service.reply(
      to: .listAudit(AuditQuery(limit: AuditQuery.maximumLimit)), as: person),
    as: UTF8.self)
  #expect(wire.components(separatedBy: #""claimedClient""#).count - 1 == (claim == nil ? 0 : count))

  // A second after `expiresAt`, any request finds the proposal expired: the service records it
  // as its own doing, in its own session, with no role and no claim.
  service.clock.set(expiring.expiresAt)
  let expired = try await entries(of: service)
  #expect(expired.count == count + 1)
  let entry = try #require(expired.first)
  #expect(
    entry
      == AuditEntry(
        id: entry.id, at: expiring.expiresAt,
        actor: .service(session: ServiceUnderTest.serviceSession), action: .expireProposal,
        result: .expired, proposalID: expiring.id))
  #expect(entry.actor.identity.kind == .known(.service))
}

/// Each entry says what was done and to what: the rule before and after where a rule changed,
/// the rule and proposal it is about, and how it came out.
@Test func entriesRecordWhatChanged() async throws {
  let deny = rule(.deny, number: 71)
  let service = ServiceUnderTest(rules: [deny])
  guard
    case .success(.change(let updated)) = try await service.send(
      .updateRule(id: deny.id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: person),
    case .success(.change(let proposed)) = try await service.send(
      .removeRule(id: deny.id, ifRevision: 2, rationale: "Unused"), as: agent),
    let proposal = proposed.proposal,
    case .success(.resolution(let approved)) = try await service.send(
      .approveProposal(id: proposal.id), as: person),
    case .success(.change(let added)) = try await service.send(
      .addRule(newRule(.deny, number: 1)), as: agent),
    let addedRule = added.rule
  else {
    Issue.record("A write did not go through")
    return
  }
  var disabled = deny
  disabled.enabled = false
  disabled.revision = 2
  let at = TestClock.start
  #expect(
    try await entries(of: service)
      == [
        AuditEntry(
          id: try #require(added.auditID), at: at, actor: actor(agent),
          action: .addRule, result: .applied, ruleID: addedRule.id, after: addedRule),
        AuditEntry(
          id: try #require(approved.auditID), at: at, actor: actor(person),
          action: .approveProposal, result: .applied, ruleID: deny.id, proposalID: proposal.id,
          before: disabled),
        AuditEntry(
          id: try #require(proposed.auditID), at: at, actor: actor(agent),
          action: .removeRule, result: .proposed, ruleID: deny.id, proposalID: proposal.id),
        AuditEntry(
          id: try #require(updated.auditID), at: at, actor: actor(person),
          action: .updateRule, result: .applied, ruleID: deny.id, before: deny, after: disabled),
      ])
}

/// Newest first, 100 unless asked for fewer or more, never over 1,000; narrowed by actor, by
/// session and by time, `since` included. A limit outside 1...1000 is refused.
@Test func auditListsNewestFirstWithinItsLimits() async throws {
  let service = ServiceUnderTest()
  var ids: [UUID] = []
  for number in 1...150 {
    // A minute apart, so the agent's 75 writes stay within its limit of 30 a minute.
    if [61, 101].contains(number) { service.clock.advance(by: 60) }
    let caller = number.isMultiple(of: 2) ? agent : person
    guard
      case .success(.change(let outcome)) = try await service.send(
        .addRule(newRule(.deny, number: number)), as: caller),
      let id = outcome.auditID
    else {
      Issue.record("Rule \(number) was not added")
      return
    }
    ids.append(id)
  }
  let newestFirst = Array(ids.reversed())
  func list(_ query: AuditQuery) async throws -> Result<[UUID], ControlError> {
    try await service.send(.listAudit(query), as: .reader).map {
      guard case .audit(let entries, _) = $0 else { return [] }
      return entries.map(\.id)
    }
  }
  #expect(try await list(AuditQuery()) == .success(Array(newestFirst.prefix(100))))
  #expect(try await list(AuditQuery(limit: 1)) == .success([newestFirst[0]]))
  #expect(try await list(AuditQuery(limit: 1000)) == .success(newestFirst))
  #expect(
    try await list(AuditQuery(actor: "example-agent", limit: 3))
      == .success([ids[149], ids[147], ids[145]]))
  #expect(
    try await list(AuditQuery(session: agent.identity.session, limit: 3))
      == .success([ids[149], ids[147], ids[145]]))
  #expect(
    try await list(AuditQuery(actor: "example-agent", session: person.identity.session))
      == .success([]))
  #expect(try await list(AuditQuery(session: TestIDs.id(9999))) == .success([]))
  #expect(
    try await list(AuditQuery(since: TestClock.start + 120))
      == .success(Array(newestFirst.prefix(50))))
  #expect(try await list(AuditQuery(actor: "nobody")) == .success([]))
  for limit in [0, -1, 1001] {
    #expect(
      try await list(AuditQuery(limit: limit))
        == .failure(.invalidRequest(reason: "limit must be from 1 to 1000")))
  }
}

/// A reader walks back through the log a page at a time: each page but the last names the entry to
/// read on from, the pages hold every entry once, with or without a criterion, and an entry the
/// log does not hold is `notFound`.
@Test func auditPagesWalkBackThroughTheLog() async throws {
  let service = ServiceUnderTest()
  var ids: [UUID] = []
  for number in 1...150 {
    let caller = number.isMultiple(of: 3) ? agent : person
    // Spread out, so the agent's writes stay under the write limit.
    service.clock.advance(by: 3)
    guard
      case .success(.change(let outcome)) = try await service.send(
        .addRule(newRule(.deny, number: number)), as: caller),
      let id = outcome.auditID
    else {
      Issue.record("Rule \(number) was not added")
      return
    }
    ids.append(id)
  }
  for (actor, expected) in [
    (nil, Array(ids.reversed())),
    ("example-agent", ids.indices.reversed().filter { ($0 + 1).isMultiple(of: 3) }.map { ids[$0] }),
  ] {
    var query = AuditQuery(actor: actor, limit: 40)
    var walked: [UUID] = []
    var pages = 0
    while true {
      guard
        case .success(.audit(let entries, let page)) = try await service.send(
          .listAudit(query), as: .reader)
      else {
        Issue.record("listAudit failed")
        return
      }
      pages += 1
      walked += entries.map(\.id)
      #expect(page.unreadable == nil)
      guard let next = page.nextBefore else { break }
      #expect(next == entries.last?.id)
      query.before = next
    }
    #expect(walked == expected)
    #expect(pages == (expected.count + 39) / 40)
  }
  #expect(
    try await service.send(.listAudit(AuditQuery(before: TestIDs.id(9999))), as: .reader)
      == .failure(.notFound))
}

/// The in-memory store keeps the newest 10,000 entries: the one after that pushes out the oldest,
/// and only it, and the service lists what the store keeps.
@Test func theAuditLogDropsTheOldestPastItsCap() async throws {
  let service = ServiceUnderTest()
  let first = Caller(role: .editor, name: "first")
  let second = Caller(role: .editor, name: "second")
  let definition = newRule(.deny, number: 1)
  // An add and a removal of the same rule, again and again: 10,001 entries in all.
  var added = UUID()
  for index in 0...InMemoryPolicyStore.maximumAuditEntries {
    let caller = index == 0 ? first : index == 1 ? second : person
    let request: ControlRequest =
      index.isMultiple(of: 2)
      ? .addRule(definition) : .removeRule(id: added, ifRevision: 1)
    guard case .success(.change(let outcome)) = try await service.send(request, as: caller),
      let rule = outcome.rule
    else {
      Issue.record("Write \(index) failed")
      return
    }
    added = rule.id
  }
  func count(by actor: String) async throws -> Int {
    guard
      case .success(.audit(let entries, _)) = try await service.send(
        .listAudit(AuditQuery(actor: actor)), as: .reader)
    else { return -1 }
    return entries.count
  }
  #expect(try await count(by: "first") == 0)
  #expect(try await count(by: "second") == 1)
}

/// The gate refuses only a role below agent, which every write call stops before the gate, so no
/// request reaches a refusal today; what the service records when one does is checked here.
@Test func aRefusalIsRecordedWithoutAChange() {
  var state = PolicyState(
    rules: [], filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "0.1.0")
  let reader = Caller(role: .reader, name: "reader")
  let change = PolicyChange.removeRule(id: TestIDs.id(7), ifRevision: 2)
  guard case .refuse = authorize(change, authority: .reader, requester: reader, on: state) else {
    Issue.record("The gate did not refuse a reader")
    return
  }
  state.recordRefusal(of: change, by: reader, claiming: nil, at: start, newID: { TestIDs.id(1) })
  #expect(
    state.audit
      == [
        AuditEntry(
          id: TestIDs.id(1), at: start, actor: actor(reader), action: .removeRule,
          result: .refused, ruleID: TestIDs.id(7))
      ])
  #expect(state.rules.isEmpty && state.proposals.isEmpty)
}
