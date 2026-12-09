import ControlAPI
import ControlClient
import Foundation
import Synchronization
import Testing
import TinyBouncerCLI
import TinyBouncerCore

/// Collects what the CLI writes to one stream.
private final class Capture: Sendable {
  private let buffer = Mutex("")

  var text: String { buffer.withLock { $0 } }

  func append(_ text: String) {
    buffer.withLock { $0 += text }
  }
}

private struct Outcome {
  var exitCode: Int32
  var stdout: String
  var stderr: String
}

private let demo = ControlClient(environment: ["TINYBOUNCER_FAKE": "1"], caller: .cli)
private let noExtension = ControlClient(environment: [:], caller: .cli)

private func invoke(
  _ arguments: [String], client: ControlClient = demo, terminal: Bool = true
) async -> Outcome {
  let stdout = Capture()
  let stderr = Capture()
  let console = Console(
    isTerminal: terminal, standardOutput: stdout.append, standardError: stderr.append)
  let code = await run(arguments: arguments, client: client, console: console)
  return Outcome(exitCode: code, stdout: stdout.text, stderr: stderr.text)
}

private func decode<Value: Decodable>(_ type: Value.Type, from text: String) throws -> Value {
  try JSONDecoder().decode(type, from: Data(text.utf8))
}

private func demoRuleID(_ last: Int) -> UUID {
  UUID(uuidString: String(format: "6F0C6E2A-0B1D-4B8E-9C11-%012d", last))!
}

private let demoStatus = """
  Filter           running
  Mode             alert
  Active profile   Work
  Extension        healthy
  API version      1
  Product version  0.0.0-fake

  """

private let demoRules = """
  ID                                    ACTION  STATE       PROCESS                      REMOTE                       PORTS   PROTOCOL  DIRECTION  ORIGIN     NOTES
  6F0C6E2A-0B1D-4B8E-9C11-000000000001  allow   active      TEAMID/com.example.browser   any                          80,443  tcp       outgoing   user       Web browsing
  6F0C6E2A-0B1D-4B8E-9C11-000000000002  deny    active      any                          domain tracking.example.net  any     any       both       blocklist
  6F0C6E2A-0B1D-4B8E-9C11-000000000003  allow   active      TEAMID/com.example.app       192.0.2.0/24                 8443    tcp       outgoing   alert
  6F0C6E2A-0B1D-4B8E-9C11-000000000004  allow   unapproved  /usr/local/bin/example-sync  api.example.org              443     tcp       outgoing   agent      Proposed by an agent
  6F0C6E2A-0B1D-4B8E-9C11-000000000005  deny    disabled    any                          2001:db8::/32                any     udp       incoming   import

  """

/// What people see on a terminal: golden text for the demo policy.
@Test(arguments: [
  (["status"] as [String], demoStatus),
  (["rules", "list"], demoRules),
  (["rules", "list", "--origin", "user", "--unapproved"], "No rules.\n"),
])
func humanOutputOnATerminal(arguments: [String], expected: String) async {
  let outcome = await invoke(arguments)
  #expect(outcome.exitCode == 0)
  #expect(outcome.stdout == expected)
  #expect(outcome.stderr.isEmpty)
}

/// JSON is the Control API's own encoding: it decodes back into the response the client got.
/// Without a terminal on stdout, JSON is the default, so scripts never parse tables.
@Test(arguments: [true, false])
func jsonOutputDecodesIntoControlAPITypes(terminal: Bool) async throws {
  let flag = terminal ? ["--json"] : []
  let status = await invoke(["status"] + flag, terminal: terminal)
  #expect(status.exitCode == 0)
  #expect(status.stderr.isEmpty)
  #expect(status.stdout.hasSuffix("}\n"))
  #expect(try decode(Response.self, from: status.stdout) == .status(try await demo.status()))

  let rules = await invoke(["rules", "list"] + flag, terminal: terminal)
  #expect(rules.exitCode == 0)
  #expect(try decode(Response.self, from: rules.stdout) == .rules(try await demo.rules()))
}

/// Flags and the demo rules they select, by the last digits of the id.
private let filterCases: [([String], [Int])] = [
  ([], [1, 2, 3, 4, 5]),
  (["--action", "deny"], [2, 5]),
  (["--origin", "agent"], [4]),
  (["--enabled"], [1, 2, 3, 4]),
  (["--disabled"], [5]),
  (["--approved"], [1, 2, 3, 5]),
  (["--unapproved"], [4]),
  (["--action", "allow", "--enabled", "--approved"], [1, 3]),
]

/// Each flag sets exactly one `RuleFilter` field.
@Test(arguments: filterCases)
func ruleFiltersMapOntoRuleFilter(flags: [String], expected: [Int]) async throws {
  let outcome = await invoke(["rules", "list", "--json"] + flags)
  #expect(outcome.exitCode == 0)
  let ids: [UUID] = expected.map(demoRuleID)
  let rules = try await demo.rules().filter { ids.contains($0.id) }
  #expect(try decode(Response.self, from: outcome.stdout) == .rules(rules))
}

private let committedSchema = URL(filePath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
  .appending(path: "Schemas/control-api.schema.json")

/// The schema needs no extension and is byte-identical to the committed file.
@Test(arguments: [true, false])
func schemaPrintsTheCommittedFile(terminal: Bool) async throws {
  let outcome = await invoke(["schema"], client: noExtension, terminal: terminal)
  #expect(outcome.exitCode == 0)
  #expect(Data(outcome.stdout.utf8) == (try Data(contentsOf: committedSchema)))
  #expect(outcome.stderr.isEmpty)
}

/// Help and version go to stdout with 0; usage errors go to stderr with 2 and show the usage.
@Test(arguments: [
  (["--help"], Int32(0), "USAGE: tinybouncer"),
  (["rules", "--help"], 0, "USAGE: tinybouncer rules"),
  (["rules", "list", "--help"], 0, "--unapproved"),
  (["status", "--help"], 0, "--json"),
  (["schema", "--help"], 0, "USAGE: tinybouncer schema"),
  (["--version"], 0, "Control API 1"),
  (["bogus"], 2, "Usage: tinybouncer"),
  (["status", "--bogus"], 2, "Usage: tinybouncer status"),
  (["rules", "list", "--action", "maybe"], 2, "Usage: tinybouncer rules list"),
  (["rules", "list", "--enabled", "--disabled"], 2, "Usage: tinybouncer rules list"),
])
func helpAndUsageErrors(arguments: [String], exitCode: Int32, expected: String) async {
  let outcome = await invoke(arguments)
  #expect(outcome.exitCode == exitCode)
  if exitCode == 0 {
    #expect(outcome.stdout.contains(expected))
    #expect(outcome.stderr.isEmpty)
  } else {
    #expect(outcome.stdout.isEmpty)
    #expect(outcome.stderr.contains(expected))
  }
}

@Test(arguments: [["status"], ["rules", "list"]])
func withoutTheExtensionNothingReachesStdout(arguments: [String]) async throws {
  let human = await invoke(arguments, client: noExtension)
  #expect(human.exitCode == 5)
  #expect(human.stdout.isEmpty)
  #expect(human.stderr.contains("extension is not running"))

  let json = await invoke(arguments, client: noExtension, terminal: false)
  #expect(json.exitCode == 5)
  #expect(json.stdout.isEmpty)
  #expect(try decode(ControlError.self, from: json.stderr) == .unavailable)
}

/// The service on the other end of the transport, answering every request with the same result.
private struct StubTransport: ControlTransport {
  let result: Result<Response, ControlError>

  func send(_ request: Data) async throws(ControlError) -> Data {
    try! JSONEncoder().encode(ResponseEnvelope(result))
  }
}

/// The exit codes are a contract with scripts: one per kind of failure.
@Test(arguments: [
  (ControlError.notPermitted(requiredRole: .editor), Int32(3), "editor"),
  (.needsApproval(proposalID: demoRuleID(42)), 4, "6F0C6E2A-0B1D-4B8E-9C11-000000000042"),
  (.unavailable, 5, "extension is not running"),
  (.notFound, 1, "Not found"),
  (.invalidRequest(reason: "Unknown field"), 1, "Unknown field"),
  (.unsupportedVersion(requested: 2), 1, "Control API version"),
])
func controlErrorsMapToExitCodes(error: ControlError, exitCode: Int32, sentence: String)
  async throws
{
  let client = ControlClient(transport: StubTransport(result: .failure(error)))
  let human = await invoke(["status"], client: client)
  #expect(human.exitCode == exitCode)
  #expect(human.stdout.isEmpty)
  #expect(human.stderr.contains(sentence))
  #expect(human.stderr.hasSuffix(".\n"))
  #expect(human.stderr.split(separator: "\n").count == 1)

  let json = await invoke(["status", "--json"], client: client)
  #expect(json.exitCode == exitCode)
  #expect(json.stdout.isEmpty)
  #expect(try decode(ControlError.self, from: json.stderr) == error)
}

/// Hostnames, process names and notes come from whoever made the rule; on a terminal they must not
/// move the cursor, set the title or start new lines, and cannot grow without bound.
@Test func hostileRuleTextIsEscapedOnATerminal() async {
  let hostile = Rule(
    id: demoRuleID(9), process: .path("/tmp/\u{9B}31mevil"), owner: .me,
    remote: .host("evil.example\u{1B}]0;owned\u{07}\nfake row"), ports: .any, protocol: .tcp,
    direction: .outgoing, action: .allow, priority: .normal, lifetime: .forever, enabled: true,
    approved: true, origin: .user,
    notes: "line one\r\nline two\u{202E}" + String(repeating: "x", count: 10_000),
    createdBy: "test", createdAt: Date(timeIntervalSince1970: 1_790_000_000))
  let client = ControlClient(transport: StubTransport(result: .success(.rules([hostile]))))
  let outcome = await invoke(["rules", "list"], client: client)
  #expect(outcome.exitCode == 0)
  let lines = outcome.stdout.split(separator: "\n", omittingEmptySubsequences: false)
  #expect(lines.count == 3)
  #expect(lines.last == "")
  let unsafe = outcome.stdout.unicodeScalars.filter {
    $0 != "\n"
      && ($0.properties.generalCategory == .control || $0.properties.generalCategory == .format)
  }
  #expect(unsafe.isEmpty)
  #expect(outcome.stdout.contains(#"evil.example\u{1B}]0;owned\u{7}\u{A}fake row"#))
  #expect(lines.allSatisfy { $0.unicodeScalars.count < 400 })
}
