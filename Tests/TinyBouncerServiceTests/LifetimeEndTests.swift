import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = TestClock.start
private let app = CodeID("ABCDE12345/com.example.app")!
private let other = CodeID("ABCDE12345/com.example.other")!

private func rule(
  _ number: Int, _ process: ProcessMatch, _ lifetime: RuleLifetime, action: RuleAction = .allow
) -> Rule {
  Rule(
    id: TestIDs.id(number),
    definition: RuleDefinition(
      process: process, owner: .me, remote: .host(DNSName("host\(number).example.com")),
      ports: .any, protocol: .tcp, direction: .outgoing, action: action, priority: .normal),
    lifetime: lifetime, enabled: true, origin: .alert, createdBy: "app", createdAt: start)
}

/// The numbers of the hosts the rules name, as `rule(_:…)` gives them.
private func hosts(of rules: [Rule]) -> [Int] {
  rules.compactMap {
    guard case .host(let host) = $0.definition.remote else { return nil }
    return Int(host.text.dropFirst(4).prefix { $0.isNumber })
  }
}

private final class Publications: Sendable {
  private let received = Mutex<[PolicyPublication]>([])
  var all: [PolicyPublication] { received.withLock { $0 } }
  func record(_ publication: PolicyPublication) { received.withLock { $0.append(publication) } }
}

private struct Fixture {
  let contents: TestStoreContents
  let publications = Publications()
  let ids = TestIDs()
  let service: PolicyService

  /// A service started on `existing`, or on an empty store and then given `rules` the way a
  /// person makes them, as a service that is running when its rules are made.
  init(_ rules: [Rule], contents existing: TestStoreContents? = nil) async throws {
    contents = existing ?? TestStoreContents(StoredPolicy(rules: [], mode: .alert))
    let publications = publications
    let ids = ids
    service = PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: SharedTestStore(contents), now: { start }, newID: { ids.next() },
      publish: { publications.record($0) })
    for rule in rules {
      let request = RequestEnvelope(
        .addRule(
          NewRule(definition: rule.definition, lifetime: rule.lifetime, enabled: true)))
      _ = await service.handle(
        try JSONEncoder().encode(request), caller: Caller(role: .admin, name: "app"))
    }
  }

  /// The numbers of the hosts the rules name, as `rule(_:…)` gives them, oldest first.
  func ruleIDs() async throws -> [Int] {
    let reply = await service.handle(
      try JSONEncoder().encode(RequestEnvelope(.listRules(RuleQuery()))),
      caller: Caller(role: .reader, name: "reader"))
    guard
      case .success(.rules(let rules)) = try JSONDecoder().decode(
        ResponseEnvelope.self, from: reply
      ).result
    else { return [] }
    return hosts(of: rules)
  }
}

/// A program quitting ends its `untilQuit` rules, by code ID or by path, and nothing else.
@Test func quittingEndsTheProgramsUntilQuitRules() async throws {
  let fixture = try await Fixture([
    rule(1, .codeID(app), .untilQuit), rule(2, .path("/tmp/tool"), .untilQuit),
    rule(3, .codeID(other), .untilQuit), rule(4, .codeID(app), .untilLogout),
    rule(5, .codeID(app), .forever), rule(6, .any, .untilQuit),
  ])
  #expect(await fixture.service.programQuit(ProcessIdentity(codeID: app, path: nil)) == 1)
  #expect(try await fixture.ruleIDs() == [2, 3, 4, 5, 6])
  #expect(
    await fixture.service.programQuit(ProcessIdentity(codeID: nil, path: "/tmp/tool")) == 1)
  #expect(
    await fixture.service.programQuit(ProcessIdentity(codeID: nil, path: nil)) == 0,
    "an unidentified program ends nothing, and a rule for any program never ends this way")
  #expect(try await fixture.ruleIDs() == [3, 4, 5, 6])
  #expect(hosts(of: fixture.contents.current.rules) == [3, 4, 5, 6])
}

/// A logout ends every `untilLogout` rule and no other.
@Test func loggingOutEndsTheUntilLogoutRules() async throws {
  let fixture = try await Fixture([
    rule(1, .codeID(app), .untilLogout), rule(2, .codeID(other), .untilLogout),
    rule(3, .codeID(app), .untilQuit), rule(4, .codeID(app), .forever),
  ])
  #expect(await fixture.service.userLoggedOut() == 2)
  #expect(try await fixture.ruleIDs() == [3, 4])
  #expect(await fixture.service.userLoggedOut() == 0)
}

/// What ends is published before the call returns, so the filter stops using the rule, and
/// recorded as the service's own doing with the rule as it was.
@Test func anEndedRuleIsPublishedAndRecorded() async throws {
  let fixture = try await Fixture([rule(1, .codeID(app), .untilQuit)])
  let connection = ConnectionAttempt(
    process: ProcessIdentity(codeID: app, path: nil), owner: .me,
    remoteHostname: "host1.example.com", port: 443, protocol: .tcp, direction: .outgoing)
  let before = fixture.publications.all
  #expect(before.last?.snapshot.evaluate(connection, at: start).verdict == .allow)

  _ = await fixture.service.programQuit(ProcessIdentity(codeID: app, path: nil))
  let after = fixture.publications.all
  #expect(after.count == before.count + 1)
  #expect(after.last?.snapshot.generation == (before.last?.snapshot.generation ?? 0) + 1)
  #expect(after.last?.snapshot.evaluate(connection, at: start).verdict == .ask)
  let entry = try #require(fixture.contents.current.audit.last)
  #expect(entry.action == .known(.removeRule) && entry.result == .known(.expired))
  #expect(entry.before?.lifetime == .untilQuit && entry.ruleID == entry.before?.id)
  #expect(entry.after == nil)
  #expect(entry.actor.identity.kind == .known(.service) && entry.actor.role == nil)

  _ = await fixture.service.programQuit(ProcessIdentity(codeID: app, path: nil))
  #expect(fixture.publications.all.count == after.count, "nothing more ended, nothing published")
}

/// A store that cannot keep the removal leaves the rule where it was, published as before, and
/// the next call ends it.
@Test func aRefusedRemovalChangesNothing() async throws {
  let fixture = try await Fixture([rule(1, .codeID(app), .untilQuit)])
  let published = fixture.publications.all.count
  fixture.contents.fail(true)
  #expect(await fixture.service.programQuit(ProcessIdentity(codeID: app, path: nil)) == 0)
  #expect(try await fixture.ruleIDs() == [1])
  #expect(fixture.publications.all.count == published)
  fixture.contents.fail(false)
  #expect(await fixture.service.programQuit(ProcessIdentity(codeID: app, path: nil)) == 1)
  #expect(try await fixture.ruleIDs().isEmpty)
}

/// Neither lifetime survives a restart of the extension: a service started on a store that holds
/// such rules drops them from the store and from the policy it publishes first.
@Test func neitherLifetimeSurvivesARestart() async throws {
  let contents = TestStoreContents(
    StoredPolicy(
      rules: [
        rule(1, .codeID(app), .untilQuit), rule(2, .codeID(app), .untilLogout),
        rule(3, .codeID(app), .forever),
        rule(4, .codeID(app), .until(start + 3600)),
      ], mode: .alert))
  let fixture = try await Fixture([], contents: contents)
  #expect(try await fixture.ruleIDs() == [3, 4])
  #expect(hosts(of: contents.current.rules) == [3, 4])
  #expect(fixture.publications.all.count == 1)
  #expect(contents.current.audit.map(\.action) == [.known(.removeRule), .known(.removeRule)])
  #expect(contents.current.audit.allSatisfy { $0.result == .known(.expired) })
}
