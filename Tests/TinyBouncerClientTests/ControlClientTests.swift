import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private func id(_ last: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-4000-8000-%012d", last))!
}

private func rule(
  _ id: UUID, createdAt seconds: TimeInterval, action: RuleAction = .allow,
  origin: RuleOrigin = .user, enabled: Bool = true, approved: Bool = true
) -> Rule {
  Rule(
    id: id,
    definition: RuleDefinition(
      process: .codeID("TEAMID/com.example.app"), owner: .me, remote: .domain("example.com"),
      ports: .any, protocol: .tcp, direction: .outgoing, action: action, priority: .normal),
    lifetime: .forever, enabled: enabled, approved: approved, origin: origin, createdBy: "test",
    createdAt: Date(timeIntervalSince1970: seconds))
}

private let oldest = rule(id(3), createdAt: 1_790_000_000, action: .deny)
private let sameSecondLowerID = rule(
  id(1), createdAt: 1_790_000_100, origin: .agent, approved: false)
private let sameSecondHigherID = rule(id(2), createdAt: 1_790_000_100, enabled: false)
private let newest = rule(id(4), createdAt: 1_790_000_200, action: .ask, origin: .alert)

private let state = PolicyState(
  rules: [newest, sameSecondHigherID, oldest, sameSecondLowerID],
  filter: .paused(until: Date(timeIntervalSince1970: 1_790_003_600)), mode: .silentDeny,
  activeProfile: "Work", extensionHealth: .degraded, productVersion: "1.2.3")

private func client(role: CallerRole = .reader) -> ControlClient {
  .fake(role: role, state: state)
}

@Test func fakeAnswersFromTheServiceState() async throws {
  let client = client()
  #expect(
    try await client.status()
      == FirewallStatus(
        filter: state.filter, mode: .silentDeny, activeProfile: "Work",
        extensionHealth: .degraded, productVersion: "1.2.3"))
  #expect(try await client.version() == ServiceVersion(productVersion: "1.2.3"))
  #expect(try await client.capabilities() == ServiceCapabilities(calls: Set(ControlCall.allCases)))
  #expect(try await client.rule(id: newest.id) == newest)
}

@Test func unknownRuleIsNotFound() async {
  await #expect(throws: ControlError.notFound) {
    try await client().rule(id: id(99))
  }
}

/// Oldest first, and the same second ordered by id, whatever order the state holds them in.
@Test(arguments: [
  (RuleQuery(), [oldest, sameSecondLowerID, sameSecondHigherID, newest]),
  (RuleQuery(action: .allow), [sameSecondLowerID, sameSecondHigherID]),
  (RuleQuery(origin: .alert), [newest]),
  (RuleQuery(enabled: false), [sameSecondHigherID]),
  (RuleQuery(approved: false), [sameSecondLowerID]),
  (RuleQuery(action: .allow, enabled: true, approved: true), []),
])
func rulesAreFilteredInAStableOrder(query: RuleQuery, expected: [Rule]) async throws {
  #expect(try await client().rules(query: query).map(\.id) == expected.map(\.id))
}

/// A transport that answers every request with the same bytes, standing in for a broken or
/// mismatched service on the other end of the connection.
private struct CannedTransport: ControlTransport {
  let reply: String

  func send(_ request: Data) async throws(ControlError) -> Data {
    Data(reply.utf8)
  }
}

@Test(arguments: [
  (#"{"apiVersion":2,"response":{"status":{}}}"#, ControlError.unsupportedVersion(requested: 2)),
  (
    #"{"apiVersion":1,"response":{"version":{"apiVersion":1,"productVersion":"0.1.0"}}}"#,
    .invalidRequest(reason: "The service answered with a response of the wrong kind")
  ),
  ("not json", .invalidRequest(reason: "The service's answer is not a valid response envelope")),
  (#"{"apiVersion":1,"error":{"code":"unavailable"}}"#, .unavailable),
])
func badAnswersSurfaceAsErrors(reply: String, expected: ControlError) async {
  let client = ControlClient(transport: CannedTransport(reply: reply))
  await #expect(throws: expected) {
    try await client.status()
  }
}

/// Neither executable can take a role above `agent` without a person confirming it.
@Test(arguments: CallerKind.allCases)
func callersRunAsAgentOnTheFake(caller: CallerKind) {
  #expect(caller.fakeRole == .agent)
}

@Test(arguments: CallerKind.allCases)
func fakeServesAReproducibleDemo(caller: CallerKind) async throws {
  let first = ControlClient.fake(role: caller.fakeRole)
  let second = ControlClient.fake(role: caller.fakeRole)
  #expect(try await first.status().extensionHealth == .healthy)
  #expect(try await first.status().productVersion.hasSuffix("-fake"))
  let rules = try await first.rules(query: RuleQuery())
  #expect(!rules.isEmpty)
  #expect(try await second.rules(query: RuleQuery()) == rules)
}

/// The shipping executables' client: until the real extension transport exists, nothing answers.
@Test func systemClientIsUnavailable() async {
  let client = ControlClient.system()
  await #expect(throws: ControlError.unavailable) { try await client.status() }
  await #expect(throws: ControlError.unavailable) { try await client.version() }
  await #expect(throws: ControlError.unavailable) { try await client.capabilities() }
  await #expect(throws: ControlError.unavailable) { try await client.rules(query: RuleQuery()) }
  await #expect(throws: ControlError.unavailable) { try await client.rule(id: id(1)) }
}
