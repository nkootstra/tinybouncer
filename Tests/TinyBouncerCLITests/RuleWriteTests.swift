import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

// `rules show`, `rules add`, `rules update` and `rules remove`.

private let denyAds = RuleDefinition(
  process: .any, owner: .anyone, remote: .domain("ads.example.net"), ports: .any,
  protocol: .any, direction: .outgoing, action: .deny, priority: .normal)

private let denyAdsFile = repositoryRoot.appending(path: "docs/examples/deny-ads.json")
  .path(percentEncoded: false)
private let allowUpdaterFile = repositoryRoot.appending(path: "docs/examples/allow-updater.json")
  .path(percentEncoded: false)

private let addedRule = Rule(
  id: demoRuleID(21), definition: denyAds, lifetime: .forever, enabled: true, origin: .agent,
  notes: "Fictional ad network", createdBy: "cli",
  createdAt: Date(timeIntervalSince1970: 1_790_000_000))

private let filedProposal = Proposal(
  id: demoRuleID(31), changes: [.removeRule(id: demoRuleID(2), ifRevision: 1)],
  rationale: "Not needed", requestedBy: "cli", status: .pending,
  createdAt: Date(timeIntervalSince1970: 1_790_000_000),
  expiresAt: Date(timeIntervalSince1970: 1_790_086_400))

private let auditID = demoRuleID(41)

private let addedRow = """
  ID                                    ACTION  PRIORITY  STATE   PROCESS  REMOTE                  TRAFFIC      ORIGIN  NOTES
  6F0C6E2A-0B1D-4B8E-9C11-000000000021  deny              active  any      domain ads.example.net  any out any  agent   Fictional ad network


  """

private func updated(_ rule: Rule) -> Rule {
  var rule = rule
  rule.revision = 2
  return rule
}

/// One answer to a write and what a person sees of it, with the exit code.
struct WriteGolden: Sendable, CustomTestStringConvertible {
  var testDescription: String
  var arguments: [String]
  var outcome: ChangeOutcome
  var exitCode: Int32
  /// On standard output, or standard error for a failure.
  var text: String
}

private let id21 = "6F0C6E2A-0B1D-4B8E-9C11-000000000021"

private let writeGoldens: [WriteGolden] = [
  WriteGolden(
    testDescription: "added",
    arguments: ["rules", "add", "--file", denyAdsFile],
    outcome: .applied(addedRule, auditID: auditID), exitCode: 0,
    text: addedRow + """
      Added rule \(id21) at revision 1.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "updated",
    arguments: ["rules", "update", id21, "--if-revision", "1", "--notes", "Fictional ad network"],
    outcome: .applied(updated(addedRule), auditID: auditID), exitCode: 0,
    text: addedRow + """
      Updated rule \(id21), now at revision 2.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "removed, from a service that names no audit entry",
    arguments: ["rules", "remove", id21, "--if-revision", "1"],
    outcome: .applied(addedRule), exitCode: 0,
    text: addedRow + """
      Removed rule \(id21).

      """),
  WriteGolden(
    testDescription: "proposed",
    arguments: ["rules", "remove", "6F0C6E2A-0B1D-4B8E-9C11-000000000002", "--if-revision", "1"],
    outcome: .proposed(filedProposal, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this change before it takes effect; nothing changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000031 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "dry run that would apply",
    arguments: ["rules", "add", "--file", denyAdsFile, "--dry-run"],
    outcome: .wouldApply(.tightening), exitCode: 0,
    text: "Would apply (tightening). Dry run: nothing was changed.\n"),
  WriteGolden(
    testDescription: "dry run that would propose",
    arguments: ["rules", "add", "--file", allowUpdaterFile, "--dry-run"],
    outcome: .wouldPropose(.widening), exitCode: 0,
    text: """
      Would propose (widening): a person would have to approve it. Dry run: nothing was changed.

      """),
  WriteGolden(
    testDescription: "dry run with an effect this version does not know",
    arguments: ["rules", "add", "--file", allowUpdaterFile, "--dry-run"],
    outcome: ChangeOutcome(
      status: .known(.wouldApply), effect: .unknown(.string("neutral\u{202E}"))),
    exitCode: 0,
    text: #"Would apply (unknown: "neutral\u{202E}"). Dry run: nothing was changed."# + "\n"),
  WriteGolden(
    testDescription: "an outcome this version does not know",
    arguments: ["rules", "add", "--file", allowUpdaterFile],
    outcome: ChangeOutcome(status: .unknown(.string("scheduled\u{1B}[2J\u{9B}0m"))), exitCode: 1,
    text: """
      The Tiny Bouncer extension answered with an outcome this tool does not know (unknown: \
      "scheduled\\u001b[2J\\u{9B}0m"), so whether anything changed is unclear: check with `tinybouncer \
      rules list`, and install matching releases.

      """),
]

/// What a person sees of each outcome, and the exit code it ends with: 0 for a change made or a
/// dry run, 4 for a proposal, 1 for an outcome this version cannot read.
@Test(arguments: writeGoldens)
func writeOutcomesOnATerminal(_ golden: WriteGolden) async {
  let (client, _) = stub(.success(.change(golden.outcome)))
  let outcome = await invoke(golden.arguments, client: client)
  #expect(outcome.exitCode == golden.exitCode)
  if golden.exitCode == 1 {
    #expect(outcome.stdout.isEmpty)
    #expect(outcome.stderr == golden.text)
  } else {
    #expect(outcome.stdout == golden.text)
    #expect(outcome.stderr.isEmpty)
  }
  #expect(unsafeScalars(in: outcome.stdout + outcome.stderr).isEmpty)
}

/// In JSON the answer is the Control API's, on standard output whatever the exit code, so a
/// script reads the proposal's id or an unknown outcome as the service sent it.
@Test(arguments: writeGoldens, [true, false])
func writeOutcomesAsJSON(_ golden: WriteGolden, terminal: Bool) async throws {
  let (client, _) = stub(.success(.change(golden.outcome)))
  let outcome = await invoke(
    golden.arguments + (terminal ? ["--json"] : []), client: client, terminal: terminal)
  #expect(outcome.exitCode == golden.exitCode)
  #expect(outcome.stderr.isEmpty)
  #expect(try decode(ControlResponse.self, from: outcome.stdout) == .change(golden.outcome))
}

@Test func showPrintsEveryFieldOfARule() async throws {
  let outcome = await invoke(["rules", "show", "6f0c6e2a-0b1d-4b8e-9c11-000000000003"])
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout == """
      ID          6F0C6E2A-0B1D-4B8E-9C11-000000000003
      Revision    1
      Action      allow
      Priority    normal
      State       active
      Process     EXAMPLE123/com.example.app
      Owner       me
      Remote      192.0.2.0/24
      Traffic     tcp out 8443
      Lifetime    forever
      Profile     Work
      Origin      alert
      Created by  demo
      Created at  2026-01-01T02:00:00Z
      Notes

      """)

  let json = await invoke(["rules", "show", "6F0C6E2A-0B1D-4B8E-9C11-000000000003", "--json"])
  #expect(json.exitCode == 0)
  #expect(
    try decode(ControlResponse.self, from: json.stdout)
      == .rule(try await demo.rule(id: demoRuleID(3))))
}

@Test(arguments: [
  (RuleLifetime.until(Date(timeIntervalSince1970: 1_800_000_000)), "until 2027-01-15T08:00:00Z"),
  (.untilQuit, "until the app quits"), (.untilLogout, "until logout"),
])
func showSpellsOutEveryLifetime(lifetime: RuleLifetime, shown: String) async {
  var rule = addedRule
  rule.lifetime = lifetime
  rule.profile = nil
  let (client, _) = stub(.success(.rule(rule)))
  let outcome = await invoke(["rules", "show", id21], client: client)
  #expect(outcome.stdout.contains("Lifetime    \(shown)\n"))
  #expect(outcome.stdout.contains("Profile     every profile\n"))
}

private let adsFileText = try! String(contentsOfFile: denyAdsFile, encoding: .utf8)

private let requestCases: [([String], String, ControlRequest)] = [
  (
    ["rules", "show", id21], "", .getRule(id: demoRuleID(21))
  ),
  (
    ["rules", "add", "--file", denyAdsFile, "--why", "Fictional ads", "--dry-run"], "",
    .addRule(
      NewRule(definition: denyAds, notes: "Fictional ad network"), rationale: "Fictional ads",
      dryRun: true)
  ),
  (
    ["rules", "add", "--file", "-"], adsFileText,
    .addRule(NewRule(definition: denyAds, notes: "Fictional ad network"))
  ),
  (
    ["rules", "add", "--file", "-"], #"{"definition": \#(definitionJSON), "enabled": false}"#,
    .addRule(NewRule(definition: denyAds, enabled: false))
  ),
  (
    ["rules", "update", id21, "--if-revision", "3", "--disable"], "",
    .updateRule(id: demoRuleID(21), ifRevision: 3, set: RuleUpdate(enabled: false))
  ),
  (
    ["rules", "update", id21, "--if-revision", "3", "--enable", "--notes", "On again"], "",
    .updateRule(
      id: demoRuleID(21), ifRevision: 3, set: RuleUpdate(enabled: true, notes: "On again"))
  ),
  (
    [
      "rules", "update", id21, "--if-revision", "3", "--file", "-", "--notes", "", "--why", "Tidy",
    ],
    #"{"lifetime": "forever", "definition": \#(definitionJSON)}"#,
    .updateRule(
      id: demoRuleID(21), ifRevision: 3,
      set: RuleUpdate(definition: denyAds, lifetime: .forever, notes: ""), rationale: "Tidy")
  ),
  (
    ["rules", "remove", id21, "--if-revision", "1", "--why", "Done", "--dry-run"], "",
    .removeRule(id: demoRuleID(21), ifRevision: 1, rationale: "Done", dryRun: true)
  ),
]

/// Each command sends exactly the request its flags say, and nothing else.
@Test(arguments: requestCases)
func commandsSendTheRequestTheirFlagsSay(
  arguments: [String], standardInput: String, expected: ControlRequest
) async throws {
  let (client, transport) = stub(.success(.change(.wouldApply(.tightening))))
  _ = await invoke(arguments, client: client, standardInput: Data(standardInput.utf8))
  #expect(try transport.requests == [expected])
}

private let definitionJSON = """
  {"action": "deny", "direction": "outgoing", "owner": "anyone", "ports": "any", \
  "priority": "normal", "process": "any", "protocol": "any", "remote": {"domain": "ads.example.net"}}
  """

private let fileRefusals: [([String], String, String)] = [
  (["rules", "add"], "not json", "the file is not JSON"),
  (["rules", "add"], "[]", "one JSON object"),
  (["rules", "add"], #"{"definition": \#(definitionJSON), "rationale": "x"}"#, "with --why"),
  (["rules", "add"], #"{"definition": \#(definitionJSON), "dryRun": true}"#, "with --dry-run"),
  (["rules", "add"], #"{"definition": \#(definitionJSON), "call": "addRule"}"#, "names a call"),
  (
    ["rules", "add"], #"{"definition": \#(definitionJSON), "id": "x"}"#,
    "a key this version does not know: id"
  ),
  (
    ["rules", "add"],
    #"{"definition": \#(definitionJSON.replacingOccurrences(of: #""any", "#, with: #""any", "country": "NL", "#))}"#,
    "a key this version does not know: definition.country"
  ),
  (
    ["rules", "add"],
    #"{"definition": \#(definitionJSON.replacingOccurrences(of: #""process": "any""#, with: #""process": {"codeID": "TEAMID/com.example.app"}"#))}"#,
    "no code ID in a known form at definition.process.codeID: write \(CodeID.forms)"
  ),
  (
    ["rules", "update", id21, "--if-revision", "1"],
    #"{"definition": \#(definitionJSON.replacingOccurrences(of: #""process": "any""#, with: #""process": {"codeID": "cdhash/ABC"}"#))}"#,
    "no code ID in a known form at definition.process.codeID: write \(CodeID.forms)"
  ),
  (["rules", "add"], "{}", "the file lacks definition"),
  (
    ["rules", "add"], #"{"definition": \#(definitionJSON), "enabled": "yes"}"#,
    "a value of the wrong type at enabled"
  ),
  (
    ["rules", "add"], #"{"definition": \#(definitionJSON), "lifetime": "untilTuesday"}"#,
    "does not accept at lifetime"
  ),
  (["rules", "update", id21, "--if-revision", "1"], #"{"profile": "Work"}"#, "know: profile"),
  (["rules", "update", id21, "--if-revision", "1"], #"{"notes": null}"#, "at notes"),
  (
    ["rules", "update", id21, "--if-revision", "1", "--enable"], #"{"enabled": true}"#,
    "the file and --enable both set enabled"
  ),
  (
    ["rules", "update", id21, "--if-revision", "1", "--notes", "x"], #"{"notes": "y"}"#,
    "the file and --notes both set notes"
  ),
  (["rules", "add"], String(repeating: " ", count: 65 * 1024) + "{}", "larger than 65536 bytes"),
]

/// A file this version cannot read fully is refused before anything is sent, naming the place in
/// it, never sent in part.
@Test(arguments: fileRefusals)
func unreadableFilesAreRefusedBeforeSending(arguments: [String], file: String, reason: String)
  async throws
{
  let (client, transport) = stub(.success(.change(.wouldApply(.tightening))))
  let human = await invoke(
    arguments + ["--file", "-"], client: client, standardInput: Data(file.utf8))
  #expect(human.exitCode == 1)
  #expect(human.stdout.isEmpty)
  #expect(human.stderr.contains(reason))
  #expect(try transport.requests.isEmpty)

  let json = await invoke(
    arguments + ["--file", "-", "--json"], client: client, standardInput: Data(file.utf8))
  #expect(json.exitCode == 1)
  guard case .invalidRequest(let sent) = try decode(ControlError.self, from: json.stderr) else {
    Issue.record("Not invalidRequest: \(json.stderr)")
    return
  }
  #expect(sent.contains(reason))
}

@Test func aMissingFileIsRefused() async throws {
  let (client, transport) = stub(.success(.change(.wouldApply(.tightening))))
  let outcome = await invoke(
    ["rules", "add", "--file", "/nonexistent/tinybouncer-rule.json"], client: client)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stderr.contains("could not be read"))
  #expect(try transport.requests.isEmpty)
}

/// A key in the file is the file author's text, and the refusal names it: escaped.
@Test func refusalsEscapeWhatTheFileSaid() async {
  let file = #"{"definition": \#(definitionJSON), "\u001b]0;owned\u0007": 1}"#
  let outcome = await invoke(["rules", "add", "--file", "-"], standardInput: Data(file.utf8))
  #expect(outcome.exitCode == 1)
  #expect(unsafeScalars(in: outcome.stderr).isEmpty)
  #expect(outcome.stderr.contains(#"\u{1B}]0;owned\u{7}"#))
}

private let demoWrites: [([String], Int32, String)] = [
  (["rules", "add", "--file", denyAdsFile], 0, "Added rule"),
  (["rules", "add", "--file", allowUpdaterFile], 4, "Proposed: a person must approve"),
  (["rules", "add", "--file", allowUpdaterFile, "--dry-run"], 0, "Would propose (widening)"),
  (["rules", "add", "--file", denyAdsFile, "--dry-run"], 0, "Would apply (tightening)"),
  (["rules", "update", demoID(1), "--if-revision", "1", "--disable"], 0, "now at revision 2"),
  (["rules", "update", demoID(1), "--if-revision", "1", "--notes", "Mine"], 4, "Proposed"),
  (["rules", "update", demoID(1), "--if-revision", "2", "--disable"], 1, "revision 1 now"),
  (["rules", "update", demoID(1), "--if-revision", "1", "--enable"], 1, "changes nothing"),
  (["rules", "remove", demoID(1), "--if-revision", "1"], 0, "Removed rule"),
  (["rules", "remove", demoID(2), "--if-revision", "1"], 4, "Proposed"),
  (["rules", "remove", demoID(9), "--if-revision", "1"], 1, "Not found"),
  (["rules", "show", demoID(9)], 1, "Not found"),
]

/// The demo's gate, through each command: an agent makes what only takes traffic away and files
/// the rest as a proposal; the service's refusals map to their exit codes.
@Test(arguments: demoWrites)
func demoWritesEndWithTheirExitCodes(arguments: [String], exitCode: Int32, text: String) async {
  let outcome = await invoke(arguments, client: ControlClient.fake(.cli))
  #expect(outcome.exitCode == exitCode)
  #expect((exitCode == 1 ? outcome.stderr : outcome.stdout).contains(text))
}

@Test func addingARuleThatExistsNamesIt() async {
  var definition = try! await demo.rule(id: demoRuleID(2)).definition
  definition.priority = .high
  let file = String(decoding: try! JSONEncoder().encode(["definition": definition]), as: UTF8.self)
  let outcome = await invoke(
    ["rules", "add", "--file", "-"], client: ControlClient.fake(.cli),
    standardInput: Data(file.utf8))
  #expect(outcome.exitCode == 1)
  #expect(outcome.stderr.contains("Already exists: rule 6F0C6E2A-0B1D-4B8E-9C11-000000000002"))
}

private func demoID(_ last: Int) -> String {
  demoRuleID(last).uuidString
}

private let usageErrors: [[String]] = [
  ["rules", "update", id21, "--if-revision", "1"],
  ["rules", "update", id21, "--disable"],
  ["rules", "update", id21, "--if-revision", "1", "--enable", "--disable"],
  ["rules", "update", id21, "--if-revision", "one", "--enable"],
  ["rules", "remove", id21],
  ["rules", "remove", "not-an-id", "--if-revision", "1"],
  ["rules", "show", "6F0C6E2A"],
  ["rules", "show"],
  ["rules", "add"],
  ["rules", "add", "--file", "-", "--rationale", "x"],
]

@Test(arguments: usageErrors)
func writeUsageErrors(arguments: [String]) async throws {
  let (client, transport) = stub(.success(.change(.wouldApply(.tightening))))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stdout.isEmpty)
  #expect(outcome.stderr.contains("Usage: tinybouncer rules"))
  #expect(try transport.requests.isEmpty)
}

private let hostileRule = Rule(
  id: demoRuleID(9),
  definition: RuleDefinition(
    process: .path("evil.example\u{1B}]0;owned\u{07}\nfake row"), owner: .me,
    remote: .host("evil.example"), ports: .any, protocol: .tcp, direction: .outgoing,
    action: .allow, priority: .normal),
  lifetime: .forever, profile: "\u{9B}31mWork", enabled: true, origin: .user,
  notes: "line one\r\nline two\u{202E}\u{2028}" + String(repeating: "x", count: 900),
  createdBy: "agent\u{1B}[8m", createdAt: Date(timeIntervalSince1970: 1_790_000_000))

/// A rule's text comes from whoever made it: escaped and cut short on a terminal, in every view of
/// a rule, and passed on unchanged in JSON.
private let hostileViews: [([String], ControlResponse)] = [
  (["rules", "show", id21], .rule(hostileRule)),
  (["rules", "add", "--file", denyAdsFile], .change(.applied(hostileRule, auditID: auditID))),
  (["rules", "remove", id21, "--if-revision", "1"], .change(.applied(hostileRule))),
]

@Test(arguments: hostileViews)
func hostileRuleTextIsEscapedInEveryView(arguments: [String], response: ControlResponse)
  async throws
{
  let (client, _) = stub(.success(response))
  let human = await invoke(arguments, client: client)
  #expect(unsafeScalars(in: human.stdout + human.stderr).isEmpty)
  #expect(human.stdout.contains(#"evil.example\u{1B}]0;owned\u{7}\u{A}fake row"#))
  #expect(human.stdout.split(separator: "\n").allSatisfy { $0.unicodeScalars.count < 400 })

  let json = await invoke(arguments + ["--json"], client: client)
  #expect(unsafeScalars(in: json.stdout).isEmpty)
  #expect(try decode(ControlResponse.self, from: json.stdout) == response)
}
