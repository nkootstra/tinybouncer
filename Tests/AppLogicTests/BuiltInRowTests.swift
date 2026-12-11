import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private let resolverID = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-0000000000B1")!
private let clockID = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-0000000000B2")!

private func builtIn(_ id: UUID, _ program: String, port: UInt16, notes: String) -> BuiltInRule {
  BuiltInRule(
    id: id,
    definition: RuleDefinition(
      process: .codeID(CodeID(program)!), owner: .anyone, remote: .any,
      ports: .only([PortRange(port)]), protocol: .udp, direction: .outgoing, action: .allow,
      priority: .high),
    notes: notes)
}

/// A fictional table; the product's own ships empty for now.
private let table = BuiltInRules(
  version: 1,
  table: [
    builtIn(
      resolverID, "apple/org.example.resolver", port: 53,
      notes: "Lets the system look up names.\u{202E}"),
    builtIn(
      clockID, "apple/org.example.clock", port: 123,
      notes: "Lets the system set its clock."),
  ])

private func session(person rules: [Rule] = []) -> ControlSession {
  let state = PolicyState(
    rules: rules, builtIn: table, filter: .running, mode: .alert, extensionHealth: .healthy,
    productVersion: "0.0.0-fake")
  return ControlSession { _ in appClient(state: state) }
}

private func list(_ session: ControlSession) async throws -> RuleList {
  try await session.ruleList().get()
}

/// The built-in rules sit apart from the person's own, under "Other" while the app's table does
/// not know them, with the service's sentence escaped; and they are not counted as the person's
/// rules, which is what the menu-bar item's tally shows.
@Test func builtInRulesAreListedApartAndNotCounted() async throws {
  let mine = Rule(
    id: UUID(), definition: PolicyState.demo.rules[0].definition, lifetime: .forever,
    enabled: true, origin: .user, createdBy: "person",
    createdAt: Date(timeIntervalSince1970: 1_790_000_000))
  let rules = try await list(session(person: [mine]))
  #expect(rules.yours.map(\.id) == [mine.id])
  #expect(rules.count == 1)
  let group = try #require(rules.builtIn.first)
  #expect(rules.builtIn.count == 1 && group.title == "Other")
  #expect(group.rows.map(\.id) == [resolverID, clockID])
  #expect(group.rows[0].sentence == #"Lets the system look up names.\u{202E}"#)
  #expect(group.rows.allSatisfy { $0.isOn && $0.revision == 1 && $0.state == "On" })
  #expect(FlowTally(counters: nil, rules: rules.count).items.map(\.value) == [1])
  #expect(try await list(ControlSession { _ in appClient(state: .demo) }).builtIn.isEmpty)
}

/// Switching off tightens, so it is sent without asking the owner; the row then reads Off at the
/// next revision.
@Test func switchingOffIsMadeAtOnce() async throws {
  let session = session()
  let row = try #require(try await list(session).builtIn.first?.rows.first)
  let owner = Owner(answer: false)
  let outcome = await session.make(row.switching(on: false)) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(outcome.message == "The built-in rule is off now.")
  #expect(owner.asked.withLock { $0 }.isEmpty)
  let after = try #require(try await list(session).builtIn.first?.rows.first)
  #expect(!after.isOn && after.revision == 2 && after.state == "Off")
}

/// Switching on widens, so the owner is asked first, in the app's words with the rule's sentence;
/// without the confirmation nothing is sent, and with it the rule is on again.
@Test func switchingOnAsksTheOwner() async throws {
  let session = session()
  let first = try #require(try await list(session).builtIn.first?.rows.first)
  _ = await session.make(first.switching(on: false)) { _ in false }
  let off = try #require(try await list(session).builtIn.first?.rows.first)

  let declined = Owner(answer: false)
  let refused = await session.make(off.switching(on: true)) { await declined.confirm($0) }
  #expect(!refused.succeeded && refused.message.contains("nothing was sent"))
  #expect(
    declined.asked.withLock { $0 } == [
      #"switch on a built-in rule, which may let more traffic through: Lets the system look up names.\u{202E}"#
    ])
  #expect(try await list(session).builtIn.first?.rows.first?.isOn == false)

  let owner = Owner(answer: true)
  let done = await session.make(off.switching(on: true)) { await owner.confirm($0) }
  #expect(done.succeeded && done.message == "The built-in rule is on now.")
  let on = try #require(try await list(session).builtIn.first?.rows.first)
  #expect(on.isOn && on.revision == 3)
}

/// A row read before the rule was switched somewhere else is a conflict, not a guess: nothing
/// is sent and the answer is in plain words.
@Test func aStaleRowIsAConflict() async throws {
  let session = session()
  let row = try #require(try await list(session).builtIn.first?.rows.first)
  _ = await session.make(row.switching(on: false)) { _ in false }
  let outcome = await session.make(row.switching(on: false)) { _ in false }
  #expect(!outcome.succeeded && outcome.message.hasPrefix("Not changed."))
  #expect(try await list(session).builtIn.first?.rows.first?.revision == 2)
}

/// The words around the section: the question before switching off names the rule's sentence.
@Test func theQuestionNamesTheRule() async throws {
  let row = try #require(try await list(session()).builtIn.first?.rows.last)
  #expect(
    BuiltInWords.confirmOff(row) == "Switch off the rule that lets the system set its clock?")
}

/// Every rule of the product's table has an entry in the app's catalog, under a heading the tab
/// shows, with one plain sentence of at most 20 words; and the catalog has nothing the table has
/// not. Rows built from the real table fall under no "Other" heading.
@Test func everyShippedRuleHasACatalogEntry() throws {
  let shipped = BuiltInRules.shipped
  #expect(Set(BuiltInCatalog.entries.keys) == Set(shipped.table.map(\.id)))
  for rule in shipped.table {
    let entry = try #require(BuiltInCatalog.entries[rule.id])
    #expect(BuiltInCatalog.groupOrder.contains(entry.group))
    #expect(entry.sentence.split(separator: " ").count <= 20)
    #expect(entry.sentence == rule.notes)
  }
  #expect(Set(BuiltInCatalog.entries.values.map(\.group)) == Set(BuiltInCatalog.groupOrder))
  let list = RuleList(shipped.rules)
  #expect(list.builtIn.map(\.title) == BuiltInCatalog.groupOrder)
  #expect(list.builtIn.flatMap(\.rows).count == shipped.table.count)
}
