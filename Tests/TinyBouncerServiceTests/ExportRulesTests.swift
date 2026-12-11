import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)
private let until = Date(timeIntervalSince1970: 1_800_000_000)

private func rule(
  _ number: Int, _ action: RuleAction, host: String, lifetime: RuleLifetime = .forever,
  profile: String? = nil, enabled: Bool = true, notes: String = "", createdAt: Date = createdAt
) -> Rule {
  Rule(
    id: TestIDs.id(number), revision: 3,
    definition: sampleDefinition(action: action, remote: .host(DNSName(host))),
    lifetime: lifetime, profile: profile, enabled: enabled, origin: .agent, notes: notes,
    createdBy: "example-agent", createdAt: createdAt)
}

/// Rules of every kind a file can and cannot hold: disabled, expired, with notes, of a profile,
/// and lasting until an app quits or the user logs out.
private let rules = [
  rule(1, .allow, host: "b.example", notes: "Web browsing"),
  rule(2, .deny, host: "a.example", lifetime: .until(until), enabled: false),
  rule(3, .ask, host: "c.example", lifetime: .untilQuit, createdAt: createdAt + 20),
  rule(4, .deny, host: "d.example", profile: "Work", createdAt: createdAt + 10),
  rule(5, .allow, host: "e.example", lifetime: .until(createdAt - 60)),
  rule(6, .deny, host: "f.example", lifetime: .untilLogout, createdAt: createdAt - 10),
]

private func export(_ rules: [Rule], as role: CallerRole = .reader) async throws -> Result<
  ControlResponse, ControlError
> {
  try await ServiceUnderTest(rules: rules).send(.exportRules, as: role)
}

/// A reader exports every rule a file can hold, enabled or not, expired or not, with its notes,
/// enabled state and lifetime, and nothing the service keeps about it. Rules of a profile and
/// rules tied to an app or a login are left out, never widened, and named oldest first.
@Test func exportHoldsEveryRuleAFileCanHold() async throws {
  let entry = { (rule: Rule, lifetime: RulesFile.Lifetime) in
    RulesFile.Entry(
      definition: rule.definition, notes: rule.notes, enabled: rule.enabled, lifetime: lifetime)
  }
  guard case .success(.export(let export)) = try await export(rules) else {
    Issue.record("No export")
    return
  }
  #expect(
    Set(export.file.rules)
      == [
        entry(rules[0], .forever), entry(rules[1], .until(until)),
        entry(rules[4], .until(createdAt - 60)),
      ])
  #expect(export.file.rules.count == 3)
  #expect(export.leftOut == [rules[5].id, rules[3].id, rules[2].id])
}

/// The order of the rules decides nothing, so the file is sorted by the JSON of its entries: the
/// same rules give the same bytes, whatever their ids, dates and the order they were made in.
@Test func exportIsTheSameForTheSameRules() async throws {
  let renumbered = rules.reversed().enumerated().map { offset, original in
    var copy = original
    copy.id = UUID()
    copy.createdAt = createdAt + TimeInterval(offset * 7)
    return copy
  }
  guard case .success(.export(let first)) = try await export(rules),
    case .success(.export(let second)) = try await export(renumbered)
  else {
    Issue.record("No export")
    return
  }
  #expect(try first.file.encoded() == second.file.encoded())
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  let entries = try first.file.rules.map { String(decoding: try encoder.encode($0), as: UTF8.self) }
  #expect(entries == entries.sorted())
}

/// Exporting reads: it is recorded nowhere, and every role may do it.
@Test(arguments: CallerRole.allCases)
func exportIsARead(role: CallerRole) async throws {
  let service = ServiceUnderTest(rules: rules)
  guard case .success(.export) = try await service.send(.exportRules, as: role) else {
    Issue.record("\(role) could not export")
    return
  }
  #expect(try await service.send(.listAudit(AuditQuery()), as: .reader) == .success(.audit([])))
  #expect(Set(try await service.rules()) == Set(rules))
}

/// The service adds no rule beyond what a file holds, but a store written elsewhere may hold
/// more. The export is then refused rather than cut short, which would drop rules without a word.
@Test func moreRulesThanAFileHoldsAreNotExported() async throws {
  let many = (0...RulesFile.maximumRules).map { number in
    rule(1000 + number, .deny, host: "h\(number).example")
  }
  #expect(
    try await export(many)
      == .failure(.invalidRequest(reason: "10001 rules; a rules file holds at most 10000")))
  #expect(try await export(Array(many.dropFirst())).map { _ in true } == .success(true))
}

/// A rules file cannot say `builtIn`, and every Tiny Bouncer has them, so they are in neither the
/// file nor `leftOut`: they are counted, whether on or off. Without any the count is 0.
@Test func builtInRulesAreCountedAndLeftOutOfTheFile() async throws {
  let service = ServiceUnderTest(rules: [rules[0]], builtIn: testBuiltIns)
  _ = try await service.send(
    .updateRule(
      id: testBuiltIns.table[0].id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: .editor)
  guard case .success(.export(let export)) = try await service.send(.exportRules, as: .reader)
  else {
    Issue.record("No export")
    return
  }
  #expect(export.file.rules.count == 1)
  #expect(export.leftOut.isEmpty)
  #expect(export.builtInCount == 2)
  guard
    case .success(.export(let none)) = try await ServiceUnderTest(rules: [rules[0]]).send(
      .exportRules, as: .reader)
  else { return }
  #expect(none.builtInCount == 0)
}

/// A service from before built-in rules does not send the count: it reads as 0.
@Test func theCountMayBeAbsent() throws {
  let json = #"{"file":{"format":"tinybouncer-rules","formatVersion":1,"rules":[]},"leftOut":[]}"#
  let export = try JSONDecoder().decode(RulesExport.self, from: Data(json.utf8))
  #expect(export == RulesExport(file: RulesFile(rules: []), leftOut: [], builtInCount: 0))
}
