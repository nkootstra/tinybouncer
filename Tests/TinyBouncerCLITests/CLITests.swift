import ControlAPI
import FakeExtension
import Foundation
import Synchronization
import Testing
import TinyBouncerCLI
import TinyBouncerClient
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

private let demo = ControlClient.fake(.cli)
private let noExtension = ControlClient.system()

private func invoke(
  _ arguments: [String], tool: CommandLineTool = .tinybouncer, client: ControlClient = demo,
  terminal: Bool = true
) async -> Outcome {
  let stdout = Capture()
  let stderr = Capture()
  let console = Console(
    isTerminal: terminal, standardOutput: stdout.append, standardError: stderr.append)
  let code = await run(
    arguments: arguments, console: console, tool: tool, client: { _ in client },
    serveMCP: { _ in
      Issue.record("Only `tinybouncer mcp` serves MCP")
      return 1
    })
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
  ID                                    ACTION  PRIORITY  STATE     PROCESS                      REMOTE                       TRAFFIC         ORIGIN     NOTES
  6F0C6E2A-0B1D-4B8E-9C11-000000000001  allow             active    TEAMID/com.example.browser   any                          tcp out 80,443  user       Web browsing
  6F0C6E2A-0B1D-4B8E-9C11-000000000002  deny    high      active    any                          domain tracking.example.net  any in+out any  blocklist
  6F0C6E2A-0B1D-4B8E-9C11-000000000003  allow             active    TEAMID/com.example.app       192.0.2.0/24                 tcp out 8443    alert
  6F0C6E2A-0B1D-4B8E-9C11-000000000004  allow             active    /usr/local/bin/example-sync  api.example.org              tcp out 443     agent      Suggested by an agent
  6F0C6E2A-0B1D-4B8E-9C11-000000000005  deny              disabled  any                          2001:db8::/32                udp in any      import

  """

/// What people see on a terminal: golden text for the demo policy.
@Test(arguments: [
  (["status"] as [String], demoStatus),
  (["rules", "list"], demoRules),
  (["rules", "list", "--origin", "user", "--disabled"], "No rules.\n"),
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
  let keys = ["activeProfile", "apiVersion", "extensionHealth", "filter", "mode", "productVersion"]
  let positions = keys.compactMap { status.stdout.range(of: "\"\($0)\" :")?.lowerBound }
  #expect(positions.count == keys.count)
  #expect(positions == positions.sorted())
  #expect(try decode(ControlResponse.self, from: status.stdout) == .status(try await demo.status()))

  let rules = await invoke(["rules", "list"] + flag, terminal: terminal)
  #expect(rules.exitCode == 0)
  #expect(try decode(ControlResponse.self, from: rules.stdout) == .rules(try await demo.rules()))
}

/// Flags and the demo rules they select, by the last digits of the id.
private let filterCases: [([String], [Int])] = [
  ([], [1, 2, 3, 4, 5]),
  (["--action", "deny"], [2, 5]),
  (["--origin", "agent"], [4]),
  (["--enabled"], [1, 2, 3, 4]),
  (["--disabled"], [5]),
  (["--action", "allow", "--enabled"], [1, 3, 4]),
  (["--action", "deny", "--origin", "import", "--disabled"], [5]),
]

/// Each flag sets exactly one `RuleQuery` field.
@Test(arguments: filterCases)
func ruleFiltersMapOntoRuleQuery(flags: [String], expected: [Int]) async throws {
  let outcome = await invoke(["rules", "list", "--json"] + flags)
  #expect(outcome.exitCode == 0)
  let ids: [UUID] = expected.map(demoRuleID)
  let rules = try await demo.rules().filter { ids.contains($0.id) }
  #expect(try decode(ControlResponse.self, from: outcome.stdout) == .rules(rules))
}

/// Each schema needs no extension and is byte-identical to its committed file.
@Test(
  arguments: [
    (["schema"], "Schemas/control-api.schema.json"),
    (["schema", "--rules-file"], "Schemas/tinybouncer-rules.schema.json"),
    (["schema", "--rules-file", "--json"], "Schemas/tinybouncer-rules.schema.json"),
  ], [true, false])
func schemaPrintsTheCommittedFile(command: ([String], String), terminal: Bool) async throws {
  let (arguments, path) = command
  let committed = URL(filePath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appending(path: path)
  let outcome = await invoke(arguments, client: noExtension, terminal: terminal)
  #expect(outcome.exitCode == 0)
  #expect(Data(outcome.stdout.utf8) == (try Data(contentsOf: committed)))
  #expect(outcome.stderr.isEmpty)
}

private let helpCases: [([String], Int32, String)] = [
  (["--help"], 0, "USAGE: tinybouncer"),
  (["rules", "--help"], 0, "USAGE: tinybouncer rules"),
  (["rules", "list", "--help"], 0, "--disabled"),
  (["status", "--help"], 0, "--json"),
  (["schema", "--help"], 0, "--rules-file"),
  (["schema", "--rules"], 2, "Usage: tinybouncer schema"),
  (["mcp", "--help"], 0, "USAGE: tinybouncer mcp"),
  (["help", "status"], 0, "USAGE: tinybouncer status"),
  (["--version"], 0, "Control API 1"),
  ([], 2, "Usage: tinybouncer"),
  (["rules"], 2, "Usage: tinybouncer"),
  (["bogus"], 2, "Usage: tinybouncer"),
  (["status", "--bogus"], 2, "Usage: tinybouncer status"),
  (["rules", "list", "--action", "maybe"], 2, "Usage: tinybouncer rules list"),
  (["rules", "list", "--enabled", "--disabled"], 2, "Usage: tinybouncer rules list"),
  (["rules", "list", "--unapproved"], 2, "Usage: tinybouncer rules list"),
]

/// Help and version go to stdout with 0; usage errors go to stderr with 2 and show the usage. A
/// missing subcommand is a usage error, so `tinybouncer rules | jq` cannot succeed on help text.
@Test(arguments: helpCases)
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

/// The demo tool names itself and says its data is fictional, so its output is never taken for a
/// real firewall's; the shipping tool says nothing about demo data.
@Test(arguments: [
  (["--help"], "USAGE: tinybouncer-demo <subcommand>"),
  (["rules", "list", "--help"], "USAGE: tinybouncer-demo rules list"),
  ([], "Usage: tinybouncer-demo"),
])
func demoToolSaysItsDataIsFictional(arguments: [String], usage: String) async {
  let demoTool = await invoke(arguments, tool: .demo)
  #expect((demoTool.stdout + demoTool.stderr).contains(usage))
  let help = await invoke(["--help"], tool: .demo)
  #expect(help.stdout.contains("fictional demo"))
  let shipping = await invoke(["--help"])
  #expect(!shipping.stdout.contains("demo"))
}

/// An agent configured from the help text must start the executable the person is running.
@Test(arguments: [
  (CommandLineTool.tinybouncer, #"{"command": "tinybouncer", "args": ["mcp"]}"#),
  (.demo, #"{"command": "/absolute/path/to/tinybouncer-demo", "args": ["mcp"]}"#),
])
func mcpHelpNamesTheToolBeingRun(tool: CommandLineTool, configuration: String) async {
  let outcome = await invoke(["mcp", "--help"], tool: tool)
  #expect(outcome.exitCode == 0)
  // Help wraps long lines.
  let words = outcome.stdout.split(whereSeparator: \.isWhitespace).joined(separator: " ")
  #expect(words.contains(configuration))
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
  let result: Result<ControlResponse, ControlError>

  func send(_ request: Data) async throws(ControlError) -> Data {
    try! JSONEncoder().encode(ResponseEnvelope(result))
  }
}

/// A client whose answers say which caller kind it was made for.
private func client(for kind: CallerKind) -> ControlClient {
  ControlClient(
    transport: StubTransport(
      result: .success(
        .status(
          FirewallStatus(
            filter: .running, mode: .alert, extensionHealth: .healthy,
            productVersion: "\(kind)")))))
}

/// `tinybouncer mcp` serves with a client made for the MCP server and never touches the CLI's,
/// which may one day get a role above agent. The other commands get the CLI's.
@Test(arguments: [
  (["mcp"], CommandLineTool.tinybouncer, [CallerKind.mcp], "mcp" as String?),
  (["mcp"], .demo, [.mcp], "mcp"),
  (["status"], .tinybouncer, [.cli], nil),
  (["status"], .demo, [.cli], nil),
])
func eachCommandGetsTheClientOfItsCallerKind(
  arguments: [String], tool: CommandLineTool, requested: [CallerKind], served: String?
) async {
  let kinds = Mutex<[CallerKind]>([])
  let servedWith = Mutex<String?>(nil)
  let console = Console(isTerminal: false, standardOutput: { _ in }, standardError: { _ in })
  let code = await run(
    arguments: arguments, console: console, tool: tool,
    client: { kind in
      kinds.withLock { $0.append(kind) }
      return client(for: kind)
    },
    serveMCP: { client in
      let version = try? await client.status().productVersion
      servedWith.withLock { $0 = version }
      return 0
    })
  #expect(code == 0)
  #expect(kinds.withLock { $0 } == requested)
  #expect(servedWith.withLock { $0 } == served)
}

/// The exit codes are a contract with scripts: one per kind of failure.
@Test(arguments: [
  (ControlError.notPermitted(requiredRole: .known(.editor)), Int32(3), "editor"),
  (.notPermitted(requiredRole: .unknown(.string("auditor\n"))), 3, #"unknown: "auditor\n""#),
  (.alreadyExists(ruleID: demoRuleID(42)), 1, "6F0C6E2A-0B1D-4B8E-9C11-000000000042"),
  (.revisionConflict(current: 4), 1, "revision 4 now"),
  (.tooManyProposals, 1, "approve or reject some"),
  (.notPending(status: .known(.expired)), 1, "proposal is expired already"),
  (.notPending(status: .unknown(.string("with\u{1B}drawn"))), 1, #"unknown: "with\u001bdrawn""#),
  (.unavailable, 5, "extension is not running"),
  (.notFound, 1, "Not found"),
  (.invalidRequest(reason: "Unknown field"), 1, "Unknown field"),
  (.unsupportedVersion(requested: 2, supported: [1]), 1, "Control API version"),
  (.unsupportedCall(call: "listConnections"), 1, "listConnections"),
  (.unrecognized(code: "quotaExceeded"), 1, "(quotaExceeded)"),
  (.unrecognized(code: "quota\u{1B}[2J\nExceeded"), 1, #"(quota\u{1B}[2J\u{A}Exceeded)"#),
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

/// A newer service on the other end of the transport: it answers each call with the bytes given
/// for it, written as that release would write them, and `unavailable` to the rest.
private struct NewerService: ControlTransport {
  let replies: [ControlCall: String]

  func send(_ request: Data) async throws(ControlError) -> Data {
    guard let call = try? JSONDecoder().decode(RequestEnvelope.self, from: request).request.call,
      let reply = replies[call]
    else { throw .unavailable }
    return Data(reply.utf8)
  }
}

private func newerStatus(_ fields: String) -> String {
  #"{"apiVersion":1,"response":{"status":{"apiVersion":1,"productVersion":"9.0.0","# + fields
    + "}}}"
}

private let newerRule = """
  {"createdAt":"2027-01-01T00:00:00Z","createdBy":"test","definition":{"action":"deny",\
  "direction":"both","owner":"anyone","ports":"any","priority":"normal","process":"any",\
  "protocol":"any","remote":{"domain":"example.com"}},"enabled":true,\
  "id":"6F0C6E2A-0B1D-4B8E-9C11-000000000009","lifetime":"forever","notes":"","origin":"user",\
  "revision":4,"labels":["sync"],"lastMatchedAt":"2027-01-02T00:00:00Z"}
  """

/// A rule with a criterion this release does not know: shown without it, the rule would look
/// broader than it is.
private let ruleWithANewCriterion = newerRule.replacingOccurrences(
  of: #""priority":"normal","#, with: #""priority":"normal","country":"NL","#)

private func rulesAnswer(_ rules: String...) -> String {
  #"{"apiVersion":1,"response":{"rules":["# + rules.joined(separator: ",") + "]}}"
}

private let runningHealthy = #""filter":"running","mode":"alert","extensionHealth":"healthy""#

/// One answer, or set of answers, from a later release and what this release's CLI makes of it.
struct NewerAnswer: Sendable, CustomTestStringConvertible {
  var testDescription: String
  var replies: [ControlCall: String]
  var arguments: [String]
  var exitCode: Int32
  /// On standard output for exit code 0, on standard error otherwise.
  var output: String
}

private let newerAnswers: [NewerAnswer] = [
  NewerAnswer(
    testDescription: "new mode",
    replies: [
      .getStatus: newerStatus(#""filter":"running","mode":"lockdown","extensionHealth":"healthy""#)
    ],
    arguments: ["status"], exitCode: 0, output: #"Mode             unknown: "lockdown""#),
  NewerAnswer(
    testDescription: "new filter state",
    replies: [
      .getStatus: newerStatus(#""filter":"draining","mode":"alert","extensionHealth":"healthy""#)
    ],
    arguments: ["status"], exitCode: 0, output: #"Filter           unknown: "draining""#),
  NewerAnswer(
    // Cut at the cell limit, after the mark.
    testDescription: "known filter state with a new field",
    replies: [
      .getStatus: newerStatus(
        #""filter":{"pausedUntil":"2027-01-01T00:00:00Z","reason":"update"},"mode":"alert","extensionHealth":"healthy""#
      )
    ],
    arguments: ["status"], exitCode: 0,
    output: #"Filter           unknown: {"pausedUntil":"2027-01-01T00:00:00Z","reason":"update"…"#),
  NewerAnswer(
    testDescription: "new filter state of another shape",
    replies: [
      .getStatus: newerStatus(#""filter":7,"mode":"alert","extensionHealth":"healthy""#)
    ],
    arguments: ["status"], exitCode: 0, output: "Filter           unknown: 7"),
  NewerAnswer(
    testDescription: "a mode that is not a string fails the call",
    replies: [
      .getStatus: newerStatus(#""filter":"running","mode":7,"extensionHealth":"healthy""#)
    ],
    arguments: ["status"], exitCode: 1, output: "could not read"),
  NewerAnswer(
    testDescription: "new extension health",
    replies: [
      .getStatus: newerStatus(#""filter":"running","mode":"alert","extensionHealth":"updating""#)
    ],
    arguments: ["status"], exitCode: 0, output: #"Extension        unknown: "updating""#),
  NewerAnswer(
    testDescription: "new mode with terminal controls",
    replies: [
      .getStatus: newerStatus(
        "\"filter\":\"running\",\"mode\":\"\u{202E}\\u001B]0;owned\\u0007\",\"extensionHealth\":\"healthy\""
      )
    ],
    arguments: ["status"], exitCode: 0,
    output: #"Mode             unknown: "\u{202E}\u001b]0;owned\u0007""#),
  NewerAnswer(
    testDescription: "new fields everywhere",
    replies: [
      .getStatus: #"""
      {"apiVersion":1,"trace":"x","response":{"debug":{},"status":{"apiVersion":2,"productVersion":"9.0.0","filter":"running","mode":"alert","extensionHealth":"healthy","uptime":{"seconds":5}}}}
      """#
    ],
    arguments: ["status"], exitCode: 0, output: "API version      2"),
  NewerAnswer(
    testDescription: "new fields in a rule record",
    replies: [.listRules: rulesAnswer(newerRule)],
    arguments: ["rules", "list"], exitCode: 0, output: "6F0C6E2A-0B1D-4B8E-9C11-000000000009  deny"),
  NewerAnswer(
    testDescription: "a rule with a new criterion fails the whole list",
    replies: [
      .listRules: rulesAnswer(newerRule, ruleWithANewCriterion),
      .getStatus: newerStatus(runningHealthy),
    ],
    arguments: ["rules", "list"], exitCode: 1, output: "could not read"),
  NewerAnswer(
    testDescription: "and leaves the other calls working",
    replies: [
      .listRules: rulesAnswer(ruleWithANewCriterion), .getStatus: newerStatus(runningHealthy),
    ],
    arguments: ["status"], exitCode: 0, output: "Filter           running"),
  NewerAnswer(
    testDescription: "new error code",
    replies: [.getStatus: #"{"apiVersion":1,"error":{"code":"quotaExceeded","retryAfter":30}}"#],
    arguments: ["status"], exitCode: 1, output: "(quotaExceeded)"),
  NewerAnswer(
    testDescription: "refusal of this API version",
    replies: [
      .getStatus:
        #"{"apiVersion":2,"error":{"code":"unsupportedVersion","requested":1,"supported":[2]}}"#
    ],
    arguments: ["status"], exitCode: 1, output: "different Control API versions"),
]

/// What a client of this release does with answers from a later one: values it does not know are
/// shown as unknown and escaped, fields it does not know are ignored, an error it does not know is
/// a failure naming its code, and an answer it cannot read fails that call alone. A new call name
/// in `getCapabilities` has no command; `ControlClientTests` covers it.
@Test(arguments: newerAnswers)
func answersFromANewerServiceAreHandledAsDocumented(_ answer: NewerAnswer) async {
  let client = ControlClient(transport: NewerService(replies: answer.replies))
  let outcome = await invoke(answer.arguments, client: client)
  #expect(outcome.exitCode == answer.exitCode)
  #expect((answer.exitCode == 0 ? outcome.stdout : outcome.stderr).contains(answer.output))
  #expect(unsafeScalars(in: outcome.stdout + outcome.stderr).isEmpty)
}

/// In JSON, a value the client does not know is passed on as the service sent it, and an answer it
/// cannot read is reported in the Control API's error form.
@Test func jsonOutputPassesUnknownValuesOnAsReceived() async throws {
  let service = NewerService(replies: [
    .getStatus: newerStatus(#""filter":"draining","mode":"lockdown","extensionHealth":"healthy""#),
    .listRules: rulesAnswer(ruleWithANewCriterion),
  ])
  let status = await invoke(["status", "--json"], client: ControlClient(transport: service))
  #expect(status.exitCode == 0)
  #expect(status.stdout.contains(#""mode" : "lockdown""#))
  #expect(status.stdout.contains(#""filter" : "draining""#))

  let rules = await invoke(["rules", "list", "--json"], client: ControlClient(transport: service))
  #expect(rules.exitCode == 1)
  #expect(rules.stdout.isEmpty)
  #expect(
    try decode(ControlError.self, from: rules.stderr) == .unrecognized(code: "undecodableAnswer"))
}

private let hostile = Rule(
  id: demoRuleID(9),
  definition: RuleDefinition(
    process: .path("evil.example\u{1B}]0;owned\u{07}\nfake row"), via: .path("\u{9B}1m\u{7F}"),
    owner: .me, remote: .host("evil.example"), ports: .any, protocol: .tcp,
    direction: .outgoing, action: .allow, priority: .normal),
  lifetime: .forever, enabled: true, origin: .user,
  notes: "line one\r\nline two\u{202E}\u{2028}" + String(repeating: "x", count: 10_000),
  createdBy: "test", createdAt: Date(timeIntervalSince1970: 1_790_000_000))

private func unsafeScalars(in text: String) -> [Unicode.Scalar] {
  text.unicodeScalars.filter {
    switch $0.properties.generalCategory {
    case .control: $0 != "\n"
    case .format, .lineSeparator, .paragraphSeparator: true
    default: false
    }
  }
}

/// Process paths and notes come from whoever made the rule; on a terminal they must not move the
/// cursor, set the title or start new lines, and cannot grow without bound.
@Test func hostileRuleTextIsEscapedOnATerminal() async {
  let client = ControlClient(transport: StubTransport(result: .success(.rules([hostile]))))
  let outcome = await invoke(["rules", "list"], client: client)
  #expect(outcome.exitCode == 0)
  let lines = outcome.stdout.split(separator: "\n", omittingEmptySubsequences: false)
  #expect(lines.count == 3)
  #expect(lines.last == "")
  #expect(unsafeScalars(in: outcome.stdout).isEmpty)
  #expect(outcome.stdout.contains(#"evil.example\u{1B}]0;owned\u{7}\u{A}fake row"#))
  #expect(lines.allSatisfy { $0.unicodeScalars.count < 400 })
}

/// JSON escapes only C0 controls by itself; DEL, C1 controls such as CSI, and bidi or line
/// separators are escaped too, so `--json` on a terminal is as safe as the table. The value is
/// unchanged.
@Test func hostileRuleTextIsEscapedInJSON() async throws {
  let client = ControlClient(transport: StubTransport(result: .success(.rules([hostile]))))
  let outcome = await invoke(["rules", "list", "--json"], client: client)
  #expect(outcome.exitCode == 0)
  #expect(unsafeScalars(in: outcome.stdout).isEmpty)
  #expect(try decode(ControlResponse.self, from: outcome.stdout) == .rules([hostile]))
}

private let unusualStatus = FirewallStatus(
  filter: .paused(until: Date(timeIntervalSince1970: 1_790_003_600)), mode: .silentDeny,
  extensionHealth: .degraded, productVersion: "1.2.3")

private let unusualRule = Rule(
  id: demoRuleID(7),
  definition: RuleDefinition(
    process: .codeID("TEAMID/com.example.app"), via: .path("/usr/libexec/helper"), owner: .me,
    remote: .localNetwork, ports: .only([PortRange(8000, through: 8100)!, PortRange(53)]),
    protocol: .udp, direction: .both, action: .ask, priority: .high),
  lifetime: .forever, enabled: false, origin: .import, createdBy: "test",
  createdAt: Date(timeIntervalSince1970: 1_790_000_000))

/// The forms the demo policy does not show.
@Test(arguments: [
  (
    ["status"], ControlResponse.status(unusualStatus),
    """
    Filter           paused until 2026-09-21T15:13:20Z
    Mode             silentDeny
    Active profile   none
    Extension        degraded
    API version      1
    Product version  1.2.3

    """
  ),
  (
    ["rules", "list"], .rules([unusualRule]),
    """
    ID                                    ACTION  PRIORITY  STATE     PROCESS                                         REMOTE         TRAFFIC                  ORIGIN  NOTES
    6F0C6E2A-0B1D-4B8E-9C11-000000000007  ask     high      disabled  TEAMID/com.example.app via /usr/libexec/helper  local network  udp in+out 53,8000-8100  import

    """
  ),
])
func humanOutputForOtherForms(arguments: [String], response: ControlResponse, expected: String)
  async
{
  let client = ControlClient(transport: StubTransport(result: .success(response)))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 0)
  #expect(outcome.stdout == expected)
}

private let readme = URL(filePath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
  .appending(path: "README.md")

/// A command line from a `sh` block in the README that runs `tinybouncer` or `tinybouncer-demo`,
/// by path or through `swift run`.
private struct ReadmeCommand {
  var tool: CommandLineTool
  var arguments: [String]
}

/// Lines are split on whitespace only: the examples are meant to be copied, so they stay that
/// simple. `mcp` is left out because it serves until standard input closes.
private func readmeCommands() throws -> [ReadmeCommand] {
  var commands: [ReadmeCommand] = []
  var fence: Substring?
  for line in try String(contentsOf: readme, encoding: .utf8).split(separator: "\n") {
    if line.hasPrefix("```") {
      fence = fence == nil ? line : nil
      continue
    }
    guard fence == "```sh" else { continue }
    var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
    if words.starts(with: ["swift", "run"]) {
      words = Array(words.dropFirst(2).drop { $0.hasPrefix("-") })
    }
    let tool: CommandLineTool
    switch words.first?.split(separator: "/").last {
    case "tinybouncer": tool = .tinybouncer
    case "tinybouncer-demo": tool = .demo
    default: continue
    }
    guard words.dropFirst().first != "mcp" else { continue }
    commands.append(ReadmeCommand(tool: tool, arguments: Array(words.dropFirst())))
  }
  return commands
}

/// A renamed command or flag in the README fails here instead of on a reader's machine. Every
/// `tinybouncer-demo` example must succeed against the fake extension, and every `tinybouncer`
/// example must fail the way it does until the system extension exists: not running, exit 5.
@Test func readmeExamplesExitAsDocumented() async throws {
  let commands = try readmeCommands()
  #expect(commands.contains { $0.tool == .demo && $0.arguments == ["status"] })
  #expect(commands.contains { $0.tool == .tinybouncer })
  for command in commands {
    let isDemo = command.tool == .demo
    let outcome = await invoke(
      command.arguments, tool: command.tool, client: isDemo ? demo : noExtension)
    #expect(
      outcome.exitCode == (isDemo ? 0 : 5),
      "\(command.tool) \(command.arguments.joined(separator: " ")): \(outcome.stderr)")
  }
}

/// Passes requests on to a demo client and keeps every request envelope it carried.
private final class RecordingTransport: ControlTransport {
  private let sent = Mutex<[Data]>([])

  var envelopes: [RequestEnvelope] {
    get throws {
      try sent.withLock { $0 }.map { try JSONDecoder().decode(RequestEnvelope.self, from: $0) }
    }
  }

  func send(_ request: Data) async throws(ControlError) -> Data {
    sent.withLock { $0.append(request) }
    let rules = try await demo.rules(query: RuleQuery())
    guard let reply = try? JSONEncoder().encode(ResponseEnvelope(.success(.rules(rules)))) else {
      throw .unavailable
    }
    return reply
  }
}

/// The CLI claims nothing about itself for now: its requests carry no `client`.
@Test func theCLIClaimsNothing() async throws {
  let recorder = RecordingTransport()
  let outcome = await invoke(
    ["rules", "list"], client: ControlClient(transport: recorder), terminal: false)
  #expect(outcome.exitCode == 0)
  let envelopes = try recorder.envelopes
  #expect(!envelopes.isEmpty)
  #expect(envelopes.allSatisfy { $0.client == nil })
}
