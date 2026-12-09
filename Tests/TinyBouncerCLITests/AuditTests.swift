import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

// `audit`.

private func id(_ last: Int) -> UUID { demoRuleID(last) }

private let session = id(201)

private let terminalIdentity = CallerIdentity(
  kind: .cli, name: "cli", session: session, user: CallerIdentity.User(id: 501, name: "demo"),
  code: CallerIdentity.Code(
    codeID: "EXAMPLE123/org.example.tinybouncer", signingID: "org.example.tinybouncer",
    teamID: "EXAMPLE123", cdhash: "0123456789abcdef0123456789abcdef01234567"),
  observed: CallerIdentity.Observed(
    path: "/usr/local/bin/tinybouncer", pid: 4242,
    launchedBy: [
      CallerIdentity.Executable(path: "/usr/local/bin/example-shell"),
      CallerIdentity.Executable(
        codeID: "EXAMPLE123/com.example.terminal",
        path: "/Applications/Example Terminal.app/Contents/MacOS/Example Terminal"),
    ],
    terminal: true))

private let rule = Rule(
  id: id(21),
  definition: RuleDefinition(
    process: .any, owner: .anyone, remote: .domain("ads.example.net"), ports: .any,
    protocol: .any, direction: .outgoing, action: .deny, priority: .normal),
  lifetime: .forever, enabled: true, origin: .agent, notes: "Fictional ad network",
  createdBy: "cli", createdAt: Date(timeIntervalSince1970: 1_790_000_000))

private let entries = [
  AuditEntry(
    id: id(303), at: Date(timeIntervalSince1970: 1_790_007_200),
    actor: .service(session: id(202)), action: .expireProposal, result: .expired,
    proposalID: id(31)),
  AuditEntry(
    id: id(302), at: Date(timeIntervalSince1970: 1_790_003_600),
    actor: AuditActor(
      identity: CallerIdentity(kind: .mcp, name: "mcp", session: id(203)), role: .agent,
      claimedClient: ClaimedClient(name: "Example Harness", version: "2.1.0")),
    action: .removeRule, result: .proposed, ruleID: id(2), proposalID: id(31)),
  AuditEntry(
    id: id(301), at: Date(timeIntervalSince1970: 1_790_000_000),
    actor: AuditActor(identity: terminalIdentity, role: .agent), action: .addRule,
    result: .applied, ruleID: id(21), after: rule),
]

private let table = """
  TIME                  ACTOR    KIND     ROLE   ACTION          RESULT    RULE                                  PROPOSAL                              CLAIMS TO BE
  2026-09-21T16:13:20Z  service  service         expireProposal  expired                                         6F0C6E2A-0B1D-4B8E-9C11-000000000031
  2026-09-21T15:13:20Z  mcp      mcp      agent  removeRule      proposed  6F0C6E2A-0B1D-4B8E-9C11-000000000002  6F0C6E2A-0B1D-4B8E-9C11-000000000031  Example Harness 2.1.0
  2026-09-21T14:13:20Z  cli      cli      agent  addRule         applied   6F0C6E2A-0B1D-4B8E-9C11-000000000021

  """

private let verbose = """
  Entry 6F0C6E2A-0B1D-4B8E-9C11-000000000303
    Time      2026-09-21T16:13:20Z
    Action    expireProposal
    Result    expired
    Proposal  6F0C6E2A-0B1D-4B8E-9C11-000000000031
  Verified
    Kind     service
    Name     service
    Session  6F0C6E2A-0B1D-4B8E-9C11-000000000202
    Role     none: the service itself
  Observed (best effort)
    nothing
  Claimed
    nothing

  Entry 6F0C6E2A-0B1D-4B8E-9C11-000000000302
    Time      2026-09-21T15:13:20Z
    Action    removeRule
    Result    proposed
    Rule      6F0C6E2A-0B1D-4B8E-9C11-000000000002
    Proposal  6F0C6E2A-0B1D-4B8E-9C11-000000000031
  Verified
    Kind     mcp
    Name     mcp
    Session  6F0C6E2A-0B1D-4B8E-9C11-000000000203
    Role     agent
  Observed (best effort)
    nothing
  Claimed
    Name     Example Harness
    Version  2.1.0

  Entry 6F0C6E2A-0B1D-4B8E-9C11-000000000301
    Time    2026-09-21T14:13:20Z
    Action  addRule
    Result  applied
    Rule    6F0C6E2A-0B1D-4B8E-9C11-000000000021
  Verified
    Kind        cli
    Name        cli
    Session     6F0C6E2A-0B1D-4B8E-9C11-000000000201
    Role        agent
    User        demo (501)
    Code ID     EXAMPLE123/org.example.tinybouncer
    Signing ID  org.example.tinybouncer
    Team ID     EXAMPLE123
    CDHash      0123456789abcdef0123456789abcdef01234567
  Observed (best effort)
    Path         /usr/local/bin/tinybouncer
    Process ID   4242
    Launched by  /usr/local/bin/example-shell
                 EXAMPLE123/com.example.terminal, /Applications/Example Terminal.…
    Terminal     yes
  Claimed
    nothing
  After
  ID                                    ACTION  PRIORITY  STATE   PROCESS  REMOTE                  TRAFFIC      ORIGIN  NOTES
  6F0C6E2A-0B1D-4B8E-9C11-000000000021  deny              active  any      domain ads.example.net  any out any  agent   Fictional ad network

  """

@Test(arguments: [(["audit"], table), (["audit", "--verbose"], verbose)])
func auditOnATerminal(arguments: [String], expected: String) async throws {
  let (client, _) = stub(.success(.audit(entries)))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 0)
  #expect(outcome.stdout == expected)
  #expect(outcome.stderr.isEmpty)

  // JSON keeps every id in full and every tier under its own key, as the service sent them.
  let json = await invoke(arguments + ["--json"], client: client)
  #expect(json.exitCode == 0)
  #expect(try decode(ControlResponse.self, from: json.stdout) == .audit(entries))
}

/// Entries the service could not read are counted below the entries, in both views, never left
/// out without a word; JSON passes the count on under `auditPage`.
@Test(arguments: [(["audit"], table), (["audit", "--verbose"], verbose)])
func unreadableEntriesAreCounted(arguments: [String], expected: String) async throws {
  for (count, line) in [
    (1, "1 entry in this part of the log cannot be read and is not shown.\n"),
    (3, "3 entries in this part of the log cannot be read and are not shown.\n"),
  ] {
    let response = ControlResponse.audit(entries, page: AuditPage(unreadable: count))
    let (client, _) = stub(.success(response))
    let outcome = await invoke(arguments, client: client)
    #expect(outcome.exitCode == 0)
    #expect(outcome.stdout == expected + line)
    let json = await invoke(arguments + ["--json"], client: client)
    #expect(try decode(ControlResponse.self, from: json.stdout) == response)
  }
}

/// When older entries pass the same options, the last line names the entry to continue from, in
/// both views; JSON passes it on under `auditPage`.
@Test(arguments: [(["audit"], table), (["audit", "--verbose"], verbose)])
func theNextPageIsNamed(arguments: [String], expected: String) async throws {
  let response = ControlResponse.audit(
    entries, page: AuditPage(nextBefore: id(301), unreadable: 2))
  let (client, _) = stub(.success(response))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout
      == expected + "2 entries in this part of the log cannot be read and are not shown.\n"
      + "Older entries: run again with --before 6F0C6E2A-0B1D-4B8E-9C11-000000000301 and the "
      + "same options.\n")
  let json = await invoke(arguments + ["--json"], client: client)
  #expect(try decode(ControlResponse.self, from: json.stdout) == response)
}

/// The demo's log starts with its few fictional entries on each run, newest first, and pages
/// back through them like any other.
@Test func theDemoLogStartsWithItsFictionalEntries() async throws {
  let firstPage = await invoke(["audit", "--limit", "2"], client: ControlClient.fake(.cli))
  #expect(firstPage.exitCode == 0)
  #expect(
    firstPage.stdout.split(separator: "\n").map { $0.split(separator: " ").prefix(2) } == [
      ["TIME", "ACTOR"], ["2026-01-01T05:00:00Z", "example-agent"],
      ["2026-01-01T03:00:00Z", "cli"],
      ["Older", "entries:"],
    ])
  let json = await invoke(["audit"], client: ControlClient.fake(.cli), terminal: false)
  #expect(try ids(in: json.stdout) == [id(403), id(402), id(401)])
  let rest = await invoke(
    ["audit", "--before", "6F0C6E2A-0B1D-4B8E-9C11-000000000402"],
    client: ControlClient.fake(.cli), terminal: false)
  #expect(try ids(in: rest.stdout) == [id(401)])
}

private func ids(in json: String) throws -> [UUID]? {
  guard case .audit(let entries, _) = try decode(ControlResponse.self, from: json) else {
    return nil
  }
  return entries.map(\.id)
}

private let sessionText = "6F0C6E2A-0B1D-4B8E-9C11-000000000201"

@Test(arguments: [
  (["audit"], AuditQuery()),
  (["audit", "--actor", "example-agent"], AuditQuery(actor: "example-agent")),
  (["audit", "--session", sessionText.lowercased()], AuditQuery(session: session)),
  (["audit", "--limit", "5"], AuditQuery(limit: 5)),
  (
    ["audit", "--before", sessionText.lowercased(), "--limit", "2"],
    AuditQuery(limit: 2, before: session)
  ),
  (
    ["audit", "--since", "2026-12-01"],
    AuditQuery(since: Date(timeIntervalSince1970: 1_796_083_200))
  ),
  (
    ["audit", "--since", "2026-12-01T09:30:00Z", "--actor", "cli", "--limit", "1000"],
    AuditQuery(since: Date(timeIntervalSince1970: 1_796_117_400), actor: "cli", limit: 1000)
  ),
])
func auditFlagsMapOntoAuditQuery(arguments: [String], expected: AuditQuery) async throws {
  let (client, transport) = stub(.success(.audit([])))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 0)
  #expect(try transport.requests == [.listAudit(expected)])
}

/// A duration counts back from when the command runs.
@Test(arguments: [("90s", 90.0), ("30m", 1800), ("24h", 86400), ("7d", 604_800), ("0h", 0)])
func sinceADurationAgo(text: String, seconds: TimeInterval) async throws {
  let (client, transport) = stub(.success(.audit([])))
  let before = Date()
  _ = await invoke(["audit", "--since", text], client: client)
  let after = Date()
  guard case .listAudit(let query) = try transport.requests.first, let since = query.since else {
    Issue.record("No since sent")
    return
  }
  // Whole seconds on the wire.
  #expect(since >= before.addingTimeInterval(-seconds - 1))
  #expect(since <= after.addingTimeInterval(-seconds))
}

@Test(arguments: [
  ["audit", "--since", "yesterday"], ["audit", "--since", "24"], ["audit", "--since", "-5h"],
  ["audit", "--since", "3w"], ["audit", "--session", "cli"], ["audit", "--limit", "many"],
  ["audit", "show"],
])
func auditUsageErrors(arguments: [String]) async throws {
  let (client, transport) = stub(.success(.audit([])))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stderr.contains("Usage: tinybouncer audit"))
  #expect(try transport.requests.isEmpty)
}

/// The service decides the limit's range; the command passes the limit on and reports the refusal.
@Test(arguments: ["0", "1001"])
func aLimitOutOfRangeIsTheServicesRefusal(limit: String) async {
  let outcome = await invoke(["audit", "--limit", limit], client: ControlClient.fake(.cli))
  #expect(outcome.exitCode == 1)
  #expect(outcome.stderr.contains("limit must be from 1 to 1000"))
}

/// Every string in an entry may come from the caller: the claimed client, the names and paths the
/// host recorded, and values from a newer release. Escaped and cut short on a terminal, in both
/// views; unchanged in JSON.
@Test(arguments: [["audit"], ["audit", "--verbose"]])
func hostileAuditTextIsEscaped(arguments: [String]) async throws {
  var identity = terminalIdentity
  identity.name = "cli\u{1B}[2K\rservice"
  identity.kind = .unknown(.string("daemon\u{07}"))
  identity.user = CallerIdentity.User(id: 0, name: "root\u{202E}")
  identity.observed?.path = "/tmp/x\u{1B}]0;owned\u{07}"
  identity.observed?.launchedBy = [CallerIdentity.Executable(path: "/tmp/\u{9B}2Jsh")]
  var actor = AuditActor(
    identity: identity, role: .agent,
    claimedClient: ClaimedClient(
      name: "tinybouncer\u{1B}[8m (verified)", version: "1.0\n  Verified\n    Role admin"))
  actor.role = .unknown(.string("root\u{1B}"))
  var entry = AuditEntry(
    id: id(304), at: Date(timeIntervalSince1970: 1_790_000_000), actor: actor, action: .addRule,
    result: .applied)
  entry.action = .unknown(.string("setMode\u{85}"))
  entry.result = .unknown(.string("done\u{2028}"))
  let (client, _) = stub(.success(.audit([entry])))

  let human = await invoke(arguments, client: client)
  #expect(human.exitCode == 0)
  #expect(unsafeScalars(in: human.stdout).isEmpty)
  #expect(!human.stdout.contains("\n    Role admin"))
  #expect(human.stdout.contains(#"unknown: "setMode"#))
  #expect(human.stdout.contains(#"tinybouncer\u{1B}[8m (verified)"#))

  let json = await invoke(arguments + ["--json"], client: client)
  #expect(unsafeScalars(in: json.stdout).isEmpty)
  #expect(try decode(ControlResponse.self, from: json.stdout) == .audit([entry]))
}

/// The claimed client's column is labelled as a claim, apart from the verified actor.
@Test func theClaimIsLabelledAsOne() async {
  let (client, _) = stub(.success(.audit(entries)))
  let outcome = await invoke(["audit"], client: client)
  let header = outcome.stdout.split(separator: "\n").first ?? ""
  #expect(header.hasSuffix("CLAIMS TO BE"))
  let verbose = await invoke(["audit", "--verbose"], client: client)
  for heading in ["Verified", "Observed (best effort)", "Claimed"] {
    #expect(verbose.stdout.split(separator: "\n").contains(Substring(heading)))
  }
}

/// An import's entry says how many rules it added and skipped.
@Test func anImportEntryCountsItsRules() async throws {
  var entry = AuditEntry(
    id: id(304), at: Date(timeIntervalSince1970: 1_790_000_000),
    actor: AuditActor(identity: terminalIdentity, role: .editor), action: .importRules,
    result: .applied)
  entry.added = 3
  entry.skipped = 2
  let (client, _) = stub(.success(.audit([entry])))
  let outcome = await invoke(["audit", "--verbose"], client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout.hasPrefix(
      """
      Entry 6F0C6E2A-0B1D-4B8E-9C11-000000000304
        Time       2026-09-21T14:13:20Z
        Action     importRules
        Result     applied
        New rules  3
        Skipped    2
      Verified

      """))
}
