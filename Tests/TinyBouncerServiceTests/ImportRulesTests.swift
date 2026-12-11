import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)
private let expiresAt = Date(timeIntervalSince1970: 1_790_086_400)
private let until = Date(timeIntervalSince1970: 1_800_000_000)
private let agent = Caller(role: .agent, name: "example-agent")
private let person = Caller(role: .editor, name: "person")

private func definition(_ action: RuleAction, _ host: String) -> RuleDefinition {
  sampleDefinition(action: action, remote: .host(DNSName(host)))
}

private func entry(
  _ action: RuleAction, _ host: String, lifetime: RulesFile.Lifetime = .forever,
  enabled: Bool = true, notes: String = ""
) -> RulesFile.Entry {
  RulesFile.Entry(
    definition: definition(action, host), notes: notes, enabled: enabled, lifetime: lifetime)
}

/// The rule the service makes from `entry` with id `number`, for `caller`.
private func made(_ entry: RulesFile.Entry, id number: Int, by caller: Caller) -> Rule {
  Rule(
    id: TestIDs.id(number), definition: entry.definition, lifetime: entry.lifetime.ruleLifetime,
    enabled: entry.enabled, origin: .import, notes: entry.notes,
    createdBy: caller.identity.name, createdAt: createdAt)
}

private func existing(
  _ action: RuleAction, _ host: String, id number: Int, lifetime: RuleLifetime = .forever,
  enabled: Bool = true
) -> Rule {
  Rule(
    id: TestIDs.id(number), definition: definition(action, host), lifetime: lifetime,
    enabled: enabled, origin: .user, notes: "Made by a person", createdBy: "person",
    createdAt: createdAt)
}

private func audit(of service: ServiceUnderTest) async throws -> [AuditEntry] {
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery()), as: .reader)
  else { throw ControlError.undecodableAnswer }
  return entries
}

private func proposals(of service: ServiceUnderTest) async throws -> [Proposal] {
  guard
    case .success(.proposals(let proposals)) = try await service.send(
      .listProposals(ProposalQuery()), as: .reader)
  else { throw ControlError.undecodableAnswer }
  return proposals
}

/// New deny rules only take traffic away, so an agent's import of them is made at once, all in
/// one step: each rule with origin `import`, the caller as its author and its notes, lifetime and
/// enabled state from the file, in the order of the file; and one audit entry for all of them.
@Test func anImportThatOnlyTightensIsMadeAtOnce() async throws {
  let service = ServiceUnderTest()
  let entries = [
    entry(.deny, "b.example", notes: "Tracker"), entry(.deny, "a.example", enabled: false),
    entry(.deny, "c.example", lifetime: .until(until)),
  ]
  let expected = entries.enumerated().map { made($1, id: $0 + 1, by: agent) }
  #expect(
    try await service.send(
      .importRules(RulesFile(rules: entries), rationale: "Shared blocklist"), as: agent)
      == .success(.imported(.applied(expected, skipped: 0, auditID: TestIDs.id(4)))))
  #expect(try await service.rules() == expected)
  let log = try await audit(of: service)
  #expect(log.count == 1)
  #expect(log.first?.action == .known(.importRules))
  #expect(log.first?.result == .known(.applied))
  #expect(log.first?.added == 3)
  #expect(log.first?.skipped == 0)
  #expect(log.first?.ruleID == nil)
}

/// One rule that may let more through makes the whole import wait for a person: every new rule is
/// filed in one proposal and none is made. Approving it goes through the gate again and makes all
/// of them, with origin `import` and the requester as author.
@Test func anImportThatMayWidenIsProposedWhole() async throws {
  let service = ServiceUnderTest()
  let entries = [entry(.deny, "a.example"), entry(.allow, "b.example", notes: "Updater")]
  let changes = entries.map { entry in
    PolicyChange.addRule(
      NewRule(
        definition: entry.definition, lifetime: entry.lifetime.ruleLifetime,
        enabled: entry.enabled, notes: entry.notes))
  }
  let proposal = Proposal(
    id: TestIDs.id(1), changes: changes, rationale: "From a colleague",
    requestedBy: "example-agent", status: .pending, createdAt: createdAt, expiresAt: expiresAt)
  #expect(
    try await service.send(
      .importRules(RulesFile(rules: entries), rationale: "From a colleague"), as: agent)
      == .success(.imported(.proposed(proposal, skipped: 0, auditID: TestIDs.id(2)))))
  #expect(try await service.rules() == [])
  #expect(try await proposals(of: service) == [proposal])
  let filed = try await audit(of: service)
  #expect(filed.map(\.action) == [.known(.importRules)])
  #expect(filed.first?.result == .known(.proposed))
  #expect(filed.first?.proposalID == proposal.id)
  #expect(filed.first?.added == 2)

  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: proposal.id), as: person)
  else {
    Issue.record("The import could not be approved")
    return
  }
  let expected = [made(entries[0], id: 3, by: agent), made(entries[1], id: 4, by: agent)]
  #expect(resolution.rules == expected)
  #expect(try await service.rules() == expected)
  // The approval is recorded as approvals are: one entry for each change it made.
  #expect(
    try await audit(of: service).prefix(2).map(\.action)
      == Array(repeating: .known(.approveProposal), count: 2))
}

/// A person may widen, so an editor's import is made at once whatever it holds; its rules are
/// still marked as imported, not as the person's own.
@Test func aPersonsImportIsMadeAtOnce() async throws {
  let service = ServiceUnderTest()
  let entries = [entry(.allow, "a.example"), entry(.ask, "b.example")]
  guard
    case .success(.imported(let outcome)) = try await service.send(
      .importRules(RulesFile(rules: entries)), as: person)
  else {
    Issue.record("No outcome")
    return
  }
  #expect(outcome.status == .known(.applied))
  #expect(outcome.rules == entries.enumerated().map { made($1, id: $0 + 1, by: person) })
}

/// An entry whose definition, lifetime and enabled state a rule has already, whatever its notes,
/// or an earlier entry has, is skipped and counted, not added twice.
@Test func entriesThereAlreadyAreSkipped() async throws {
  let there = existing(.deny, "a.example", id: 90, lifetime: .until(until), enabled: false)
  let service = ServiceUnderTest(rules: [there])
  let entries = [
    entry(.deny, "a.example", lifetime: .until(until), enabled: false, notes: "Other notes"),
    entry(.deny, "b.example"), entry(.deny, "b.example", notes: "Twice"),
  ]
  #expect(
    try await service.send(.importRules(RulesFile(rules: entries), dryRun: true), as: agent)
      == .success(.imported(.wouldApply(.tightening, added: 1, skipped: 2))))
  #expect(
    try await service.send(.importRules(RulesFile(rules: entries)), as: agent)
      == .success(
        .imported(
          .applied([made(entries[1], id: 1, by: agent)], skipped: 2, auditID: TestIDs.id(2))))
  )
  #expect(try await audit(of: service).first?.skipped == 2)
}

/// An import adds and never changes: an entry whose definition a rule has with another lifetime
/// or enabled state refuses the whole import, as `addRule` would, and two such entries in the file
/// refuse it too. Nothing is made, filed or recorded, dry run or not.
@Test(arguments: [false, true])
func clashingEntriesRefuseTheWholeImport(dryRun: Bool) async throws {
  let there = existing(.deny, "a.example", id: 90)
  let service = ServiceUnderTest(rules: [there])
  let clashes: [([RulesFile.Entry], ControlError)] = [
    (
      [entry(.deny, "new.example"), entry(.deny, "a.example", enabled: false)],
      .alreadyExists(ruleID: there.id)
    ),
    (
      [entry(.deny, "new.example"), entry(.deny, "a.example", lifetime: .until(until))],
      .alreadyExists(ruleID: there.id)
    ),
    (
      [
        entry(.deny, "b.example"), entry(.deny, "new.example"),
        entry(.deny, "b.example", enabled: false),
      ],
      .invalidRequest(
        reason: "rules[0] and rules[2] have the same definition but another lifetime or enabled "
          + "state")
    ),
  ]
  for (entries, error) in clashes {
    for caller in [agent, person] {
      #expect(
        try await service.send(.importRules(RulesFile(rules: entries), dryRun: dryRun), as: caller)
          == .failure(error))
    }
  }
  #expect(try await service.rules() == [there])
  #expect(try await audit(of: service) == [])
}

/// Importing what is all there already changes nothing, so it is refused as an update that sets
/// what a rule has already is: `invalidRequest`, recorded nowhere. So is an empty file.
@Test func anImportWithNothingNewIsRefused() async throws {
  let there = existing(.allow, "a.example", id: 90)
  let service = ServiceUnderTest(rules: [there])
  let same = RulesFile(rules: [entry(.allow, "a.example"), entry(.allow, "a.example")])
  #expect(
    try await service.send(.importRules(same), as: agent)
      == .failure(
        .invalidRequest(reason: "nothing to import: every rule in the file is there already")))
  #expect(
    try await service.send(.importRules(RulesFile(rules: []), dryRun: true), as: agent)
      == .failure(.invalidRequest(reason: "the file holds no rules")))
  #expect(try await audit(of: service) == [])
}

/// The caps on what a writer says hold per entry: notes of at most 1,000 Unicode scalars in each,
/// and a rationale of at most 500. A reader is refused for its role before either is read.
@Test func importTextIsRefusedAtTheCap() async throws {
  let service = ServiceUnderTest()
  let long = String(repeating: "n", count: NewRule.maximumNotesLength + 1)
  let file = RulesFile(rules: [entry(.deny, "a.example"), entry(.deny, "b.example", notes: long)])
  #expect(
    try await service.send(.importRules(file), as: agent)
      == .failure(.invalidRequest(reason: "rules[1].notes may hold at most 1000 characters")))
  let fits = RulesFile(rules: [entry(.deny, "a.example")])
  let rationale = String(repeating: "r", count: Proposal.maximumRationaleLength + 1)
  #expect(
    try await service.send(.importRules(fits, rationale: rationale), as: agent)
      == .failure(.invalidRequest(reason: "rationale may hold at most 500 characters")))
  #expect(
    try await service.send(.importRules(file), as: .reader)
      == .failure(.notPermitted(requiredRole: .known(.agent))))
  #expect(try await service.rules() == [])
}

/// An import that would take the rules beyond what the service keeps is refused whole, not cut
/// at the cap; one that fits exactly is made.
@Test func anImportBeyondTheRuleCapIsRefusedWhole() async throws {
  let rules = (1...(PolicyState.maximumRules - 2)).map { number in
    existing(.deny, "h\(number).example", id: 100_000 + number)
  }
  let service = ServiceUnderTest(rules: rules)
  let three = RulesFile(rules: ["x", "y", "z"].map { entry(.deny, "\($0).example") })
  #expect(
    try await service.send(.importRules(three), as: person)
      == .failure(
        .invalidRequest(
          reason: "the firewall keeps at most 10000 rules: it has 9998 and the file adds 3")))
  #expect(try await service.rules().count == rules.count)
  let two = RulesFile(rules: Array(three.rules.prefix(2)))
  guard case .success(.imported(let outcome)) = try await service.send(.importRules(two), as: agent)
  else {
    Issue.record("An import that fits was refused")
    return
  }
  #expect(outcome.added == 2)
  #expect(try await service.rules().count == PolicyState.maximumRules)
}

/// A dry run says what would happen to the whole import and changes nothing: no rule, no
/// proposal, no entry, and the next proposal still gets the first id. A proposal waits like any
/// other, so an import is refused while 100 do.
@Test func dryRunsAndTheProposalCap() async throws {
  let service = ServiceUnderTest()
  let widening = RulesFile(rules: [entry(.deny, "a.example"), entry(.allow, "b.example")])
  #expect(
    try await service.send(.importRules(widening, dryRun: true), as: agent)
      == .success(.imported(.wouldPropose(.widening, added: 2, skipped: 0))))
  #expect(
    try await service.send(.importRules(widening, dryRun: true), as: person)
      == .success(.imported(.wouldApply(.widening, added: 2, skipped: 0))))
  #expect(try await service.rules() == [])
  #expect(try await audit(of: service) == [])
  guard
    case .success(.imported(let outcome)) = try await service.send(
      .importRules(widening), as: agent)
  else {
    Issue.record("No outcome")
    return
  }
  #expect(outcome.proposal?.id == TestIDs.id(1))
  // From callers of their own (a name each), so that a hundred in a row stay within the write limit.
  for number in 2...Proposal.maximumPending {
    _ = try await service.send(
      .addRule(NewRule(definition: definition(.allow, "p\(number).example"))),
      as: Caller(
        role: .agent, name: "example-agent-\(number)", session: TestIDs.id(10_000 + number)))
  }
  for dryRun in [true, false] {
    #expect(
      try await service.send(.importRules(widening, dryRun: dryRun), as: agent)
        == .failure(.tooManyProposals))
  }
}

/// What a service exports, a service that starts empty imports as a person, and exports again
/// byte for byte. Its ids are random, so the order of the file cannot come from them.
@Test func exportImportExportRoundTrips() async throws {
  let rules = [
    existing(.allow, "b.example", id: 1, lifetime: .until(until)),
    existing(.deny, "a.example", id: 2, enabled: false),
    existing(.ask, "c.example", id: 3),
    existing(.deny, "d.example", id: 4, lifetime: .until(createdAt - 60)),
  ]
  guard
    case .success(.export(let first)) = try await ServiceUnderTest(rules: rules).send(
      .exportRules, as: .reader)
  else {
    Issue.record("No export")
    return
  }
  #expect(first.file.rules.count == rules.count)
  let empty = PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0"))
  let caller = Caller(role: .editor, name: "person")
  let request = { (request: ControlRequest) async throws -> Result<ControlResponse, ControlError> in
    let reply = await empty.handle(
      try JSONEncoder().encode(RequestEnvelope(request)), caller: caller)
    return try JSONDecoder().decode(ResponseEnvelope.self, from: reply).result
  }
  guard case .success(.imported(let imported)) = try await request(.importRules(first.file)),
    case .success(.export(let second)) = try await request(.exportRules)
  else {
    Issue.record("The round trip failed")
    return
  }
  #expect(imported.added == rules.count)
  #expect(imported.rules?.allSatisfy { $0.origin == .import } == true)
  #expect(try second.file.encoded() == first.file.encoded())
  #expect(second.leftOut == [])
}

/// A file entry that repeats a built-in rule follows the rule for any rule: skipped when its
/// definition, lifetime and enabled state are the rule's, `alreadyExists` naming the built-in
/// rule when another state is asked for. A file holding only such entries has nothing new.
@Test func anEntryThatRepeatsABuiltInRuleIsSkippedOrRefused() async throws {
  let builtIn = testBuiltIns.table[0]
  let same = RulesFile.Entry(definition: builtIn.definition)
  let service = ServiceUnderTest(builtIn: testBuiltIns)
  #expect(
    try await service.send(
      .importRules(RulesFile(rules: [same, entry(.deny, "a.example")]), rationale: "Both"),
      as: person)
      == .success(
        .imported(
          .applied(
            [made(entry(.deny, "a.example"), id: 1, by: person)], skipped: 1,
            auditID: TestIDs.id(2)))))
  #expect(
    try await service.send(
      .importRules(RulesFile(rules: [same]), rationale: "Only the built-in"), as: person)
      == .failure(
        .invalidRequest(reason: "nothing to import: every rule in the file is there already")))
  var off = same
  off.enabled = false
  #expect(
    try await service.send(.importRules(RulesFile(rules: [off]), rationale: "Off"), as: person)
      == .failure(.alreadyExists(ruleID: builtIn.id)))
}
