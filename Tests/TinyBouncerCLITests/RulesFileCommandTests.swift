import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

// `rules export` and `rules import`.

private func example(_ name: String) -> String {
  repositoryRoot.appending(path: "docs/examples/\(name)").path(percentEncoded: false)
}

private let blocklistFile = example("blocklist.tinybouncer-rules")
private let sharedFile = example("shared.tinybouncer-rules")
private let auditID = demoRuleID(41)

private let denyAds = RuleDefinition(
  process: .any, owner: .anyone, remote: .domain("ads.example.net"), ports: .any,
  protocol: .any, direction: .outgoing, action: .deny, priority: .normal)

private let importedRule = Rule(
  id: demoRuleID(21), definition: denyAds, lifetime: .forever, enabled: true, origin: .import,
  notes: "Fictional ad network", createdBy: "cli",
  createdAt: Date(timeIntervalSince1970: 1_790_000_000))

private let filedProposal = Proposal(
  id: demoRuleID(31), changes: [.addRule(NewRule(definition: denyAds))], rationale: "",
  requestedBy: "cli", status: .pending, createdAt: Date(timeIntervalSince1970: 1_790_000_000),
  expiresAt: Date(timeIntervalSince1970: 1_790_086_400))

private let leftOutNote = """
  Left out 1 rule that a rules file cannot hold, as it belongs to one profile or lasts until an \
  app quits or the user logs out:
    6F0C6E2A-0B1D-4B8E-9C11-000000000003

  """

/// The file goes to standard output as the file's own JSON, on a terminal or not, so it can be
/// redirected into a file and imported as it is; the rule it left out is named on standard error.
@Test(arguments: [true, false])
func exportWritesTheRulesFile(terminal: Bool) async throws {
  let outcome = await invoke(["rules", "export"], terminal: terminal)
  #expect(outcome.exitCode == 0)
  let export = try await demo.exportRules()
  #expect(outcome.stdout == String(decoding: try export.file.encoded(), as: UTF8.self))
  #expect(try RulesFile(decoding: Data(outcome.stdout.utf8)) == export.file)
  #expect(export.file.rules.count == 4)
  #expect(outcome.stderr == leftOutNote)
}

/// With --output the file goes there, and standard output says so, or in JSON gives the answer,
/// left-out ids included.
@Test func exportWritesToAFileWithOutput() async throws {
  let directory = FileManager.default.temporaryDirectory.appending(
    path: "tinybouncer-export-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: directory) }
  let path = directory.appending(path: "demo.tinybouncer-rules").path(percentEncoded: false)
  let export = try await demo.exportRules()

  let outcome = await invoke(["rules", "export", "--output", path])
  #expect(outcome.exitCode == 0)
  #expect(try Data(contentsOf: URL(filePath: path)) == export.file.encoded())
  #expect(outcome.stdout == "Wrote 4 rules to \(path).\n" + leftOutNote)
  #expect(outcome.stderr.isEmpty)

  let json = await invoke(["rules", "export", "-o", path, "--json"])
  #expect(json.exitCode == 0)
  #expect(try decode(ControlResponse.self, from: json.stdout) == .export(export))

  let unwritable = await invoke(["rules", "export", "-o", directory.path(percentEncoded: false)])
  #expect(unwritable.exitCode == 1)
  #expect(unwritable.stderr.contains("could not be written"))
}

/// One answer to an import and what a person sees of it, with the exit code.
struct ImportGolden: Sendable, CustomTestStringConvertible {
  var testDescription: String
  var outcome: ImportOutcome
  var exitCode: Int32
  /// On standard output, or standard error for a failure.
  var text: String
}

private let importGoldens: [ImportGolden] = [
  ImportGolden(
    testDescription: "imported",
    outcome: .applied([importedRule], skipped: 1, auditID: auditID), exitCode: 0,
    text: """
      ID                                    ACTION  PRIORITY  STATE   PROCESS  REMOTE                  TRAFFIC      ORIGIN  NOTES
      6F0C6E2A-0B1D-4B8E-9C11-000000000021  deny              active  any      domain ads.example.net  any out any  import  Fictional ad network

      Imported 1 rule.
      Skipped 1 rule there already.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  ImportGolden(
    testDescription: "proposed",
    outcome: .proposed(filedProposal, skipped: 0, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this import before any of its 1 rule takes effect; nothing \
      changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000031 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  ImportGolden(
    testDescription: "dry run that would apply",
    outcome: .wouldApply(.tightening, added: 2, skipped: 3), exitCode: 0,
    text: """
      Would import 2 rules (tightening). Skipped 3 rules there already.
      Dry run: nothing was changed.

      """),
  ImportGolden(
    testDescription: "dry run that would propose",
    outcome: .wouldPropose(.widening, added: 2, skipped: 0), exitCode: 0,
    text: """
      Would propose importing 2 rules (widening): a person would have to approve them. Dry run: \
      nothing was changed.

      """),
  ImportGolden(
    testDescription: "an outcome this version does not know",
    outcome: ImportOutcome(status: .unknown(.string("queued\u{1B}[2J")), added: 1, skipped: 0),
    exitCode: 1,
    text: """
      The Tiny Bouncer extension answered with an outcome this tool does not know (unknown: \
      "queued\\u001b[2J"), so whether anything changed is unclear: check with `tinybouncer rules \
      list`, and install matching releases.

      """),
]

/// What a person sees of each outcome of an import, with the exit codes of the other writes: 0
/// for rules made or a dry run, 4 for a proposal, 1 for an outcome this version cannot read. The
/// file goes to the service as it was read, with --why and --dry-run.
@Test(arguments: importGoldens)
func importOutcomesOnATerminal(_ golden: ImportGolden) async throws {
  let (client, transport) = stub(.success(.imported(golden.outcome)))
  let outcome = await invoke(
    ["rules", "import", blocklistFile, "--why", "Shared list", "--dry-run"], client: client)
  #expect(outcome.exitCode == golden.exitCode)
  if golden.exitCode == 1 {
    #expect(outcome.stdout.isEmpty)
    #expect(outcome.stderr == golden.text)
  } else {
    #expect(outcome.stdout == golden.text)
    #expect(outcome.stderr.isEmpty)
  }
  #expect(unsafeScalars(in: outcome.stdout + outcome.stderr).isEmpty)
  let file = try RulesFile(decoding: Data(contentsOf: URL(filePath: blocklistFile)))
  #expect(
    try transport.requests == [.importRules(file, rationale: "Shared list", dryRun: true)])
}

@Test(arguments: importGoldens, [true, false])
func importOutcomesAsJSON(_ golden: ImportGolden, terminal: Bool) async throws {
  let (client, _) = stub(.success(.imported(golden.outcome)))
  let outcome = await invoke(
    ["rules", "import", blocklistFile] + (terminal ? ["--json"] : []), client: client,
    terminal: terminal)
  #expect(outcome.exitCode == golden.exitCode)
  #expect(outcome.stderr.isEmpty)
  #expect(try decode(ControlResponse.self, from: outcome.stdout) == .imported(golden.outcome))
}

/// A rules file whose one rule names code in no known form.
private let badCodeIDFile = """
  {"format":"tinybouncer-rules","formatVersion":1,"rules":[{"definition":{"action":"deny", \
  "direction":"outgoing","owner":"anyone","ports":"any","priority":"normal", \
  "process":{"codeID":"TEAMID/com.example.app"},"protocol":"any", \
  "remote":{"domain":"ads.example.net"}}}]}
  """

/// The file is read as strictly as the service reads it, before anything is sent: a key this
/// version does not know, a newer format version or a file for `rules add` is refused, naming
/// where, escaped, and the service never hears of it.
@Test(arguments: [
  (
    #"{"format":"tinybouncer-rules","formatVersion":1,"rules":[{"definition":{},"x\u001b[2J":1}]}"#,
    #"rules[0].x\u{1B}[2J: Unknown key"#
  ),
  (badCodeIDFile, "rules[0].definition.process.codeID: Not a code ID: write \(CodeID.forms)"),
  (
    #"{"format":"tinybouncer-rules","formatVersion":2,"rules":[]}"#,
    "formatVersion: Format version 2; this release reads version 1"
  ),
  (#"{"definition":{}}"#, "format: Missing"),
  ("not json", "Not valid JSON"),
])
func importRefusesAFileItCannotRead(file: String, reason: String) async throws {
  let (client, transport) = stub(.failure(.unavailable))
  let outcome = await invoke(
    ["rules", "import", "-"], client: client, standardInput: Data(file.utf8))
  #expect(outcome.exitCode == 1)
  #expect(outcome.stdout.isEmpty)
  #expect(
    outcome.stderr
      == "Invalid request (not a rules file this release reads: \(reason)), so check the "
      + "command with --help.\n")
  #expect(unsafeScalars(in: outcome.stderr).isEmpty)
  #expect(try transport.requests.isEmpty)
}

/// A file over the request cap of 64 KiB is refused whole as it is read, before anything is sent,
/// and nothing changes.
@Test func anImportOverTheRequestSizeIsRefusedWhole() async throws {
  let rules = (0..<700).map { index in
    RulesFile.Entry(
      definition: RuleDefinition(
        process: .any, owner: .anyone, remote: .domain(DNSName("ads\(index).example.net")),
        ports: .any,
        protocol: .any, direction: .outgoing, action: .deny, priority: .normal),
      notes: String(repeating: "n", count: 100))
  }
  let file = try RulesFile(rules: rules).encoded()
  let client = ControlClient.fake(.cli)
  let outcome = await invoke(["rules", "import", "-"], client: client, standardInput: file)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stdout.isEmpty)
  #expect(
    outcome.stderr
      == "Invalid request (the file is larger than 65536 bytes), so check the command with "
      + "--help.\n")
  #expect(try await client.rules().count == PolicyState.demo.rules.count)
}

/// `rules add --file` takes one rule and `rules import` a rules file; neither reads the other's.
@Test func addAndImportTakeDifferentFiles() async throws {
  let add = await invoke(["rules", "add", "--file", blocklistFile], client: .fake(.cli))
  #expect(add.exitCode == 1)
  #expect(add.stderr.contains("the file has a key this version does not know"))
  let deny = example("deny-ads.json")
  let importing = await invoke(["rules", "import", deny], client: .fake(.cli))
  #expect(importing.exitCode == 1)
  #expect(importing.stderr.contains("not a rules file this release reads"))
}

/// Against the demo: what it has already is skipped, a file of deny rules is imported at once,
/// and one that also allows something is proposed whole, exit 4.
@Test func importsAgainstTheDemo() async throws {
  let blocklist = await invoke(["rules", "import", blocklistFile], client: .fake(.cli))
  #expect(blocklist.exitCode == 0)
  #expect(blocklist.stdout.contains("domain ads.example.net"))
  #expect(
    blocklist.stdout.contains("\nImported 1 rule.\nSkipped 1 rule there already.\nAudit entry "))
  let shared = await invoke(["rules", "import", sharedFile], client: .fake(.cli))
  #expect(shared.exitCode == 4)
  #expect(
    shared.stdout.hasPrefix(
      "Proposed: a person must approve this import before any of its 2 rules"))
}

/// What one service exports, an empty one imports from a person, and exports again, byte for byte.
@Test func exportImportExportRoundTrips() async throws {
  let first = await invoke(["rules", "export"], terminal: false)
  let directory = FileManager.default.temporaryDirectory.appending(
    path: "tinybouncer-roundtrip-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: directory) }
  let path = directory.appending(path: "demo.tinybouncer-rules")
  try Data(first.stdout.utf8).write(to: path)

  let empty = ControlClient.fake(
    Caller(role: .editor, identity: CallerIdentity(kind: .cli, name: "person", session: UUID())),
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0"))
  let imported = await invoke(
    ["rules", "import", path.path(percentEncoded: false)], client: empty)
  #expect(imported.exitCode == 0)
  #expect(imported.stdout.contains("Imported 4 rules.\n"))
  let second = await invoke(["rules", "export"], client: empty, terminal: false)
  #expect(second.exitCode == 0)
  #expect(second.stdout == first.stdout)
  #expect(second.stderr.isEmpty)
}
