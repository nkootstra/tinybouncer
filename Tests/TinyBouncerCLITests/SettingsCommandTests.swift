import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

// `mode set`, `filter pause`, `filter resume`, `agents off`, `agents on` and `agents narrow`.

private let auditID = demoRuleID(41)

private let filedPause = Proposal(
  id: demoRuleID(32), changes: [.pauseFilter(minutes: 30)],
  rationale: "Installing an update", requestedBy: "cli", status: .pending,
  createdAt: Date(timeIntervalSince1970: 1_790_000_000),
  expiresAt: Date(timeIntervalSince1970: 1_790_086_400))

private let settingGoldens: [WriteGolden] = [
  WriteGolden(
    testDescription: "mode set",
    arguments: ["mode", "set", "silentDeny"],
    outcome: .applied(mode: .silentDeny, auditID: auditID), exitCode: 0,
    text: """
      The mode is silentDeny now: a connection no rule covers, or that an ask rule covers, is \
      meant to be denied; this build does not enforce modes yet and allows and logs it.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "mode set to a mode this version does not know",
    arguments: ["mode", "set", "silentDeny"],
    outcome: ChangeOutcome(status: .known(.applied), mode: .unknown(.string("lockdown\u{1B}[2J"))),
    exitCode: 0,
    text: #"The mode is unknown: "lockdown\u001b[2J" now."# + "\n"),
  WriteGolden(
    testDescription: "mode set proposed",
    arguments: ["mode", "set", "silentAllow"],
    outcome: .proposed(filedPause, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this change before it takes effect; nothing changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000032 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "filter pause",
    arguments: ["filter", "pause", "--minutes", "30"],
    outcome: .applied(
      filter: .paused(until: Date(timeIntervalSince1970: 1_790_001_800)), auditID: auditID),
    exitCode: 0,
    text: """
      The filter is paused until 2026-09-21T14:43:20Z: every connection is allowed until then.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "filter pause proposed",
    arguments: ["filter", "pause", "--minutes", "30"],
    outcome: .proposed(filedPause, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this change before it takes effect; nothing changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000032 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "filter pause dry run",
    arguments: ["filter", "pause", "--minutes", "30", "--dry-run"],
    outcome: .wouldPropose(.widening), exitCode: 0,
    text: """
      Would propose (widening): a person would have to approve it. Dry run: nothing was changed.

      """),
  WriteGolden(
    testDescription: "filter resume",
    arguments: ["filter", "resume"],
    outcome: .applied(filter: .running), exitCode: 0,
    text: "The filter is running.\n"),
  WriteGolden(
    testDescription: "filter resume to a state this version does not know",
    arguments: ["filter", "resume"],
    outcome: ChangeOutcome(
      status: .known(.applied), filter: .unknown(.object(["stopping\u{202E}": .bool(true)]))),
    exitCode: 0,
    text: #"The filter is unknown: {"stopping\u{202E}":true} now."# + "\n"),
  WriteGolden(
    testDescription: "agents off",
    arguments: ["agents", "off"],
    outcome: .applied(agentAccess: .off, auditID: auditID), exitCode: 0,
    text: """
      Agent access is off: Tiny Bouncer answers no call from its MCP server.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "agents on",
    arguments: ["agents", "on"],
    outcome: .applied(agentAccess: .on), exitCode: 0,
    text: "Agent access is on: AI agents may use Tiny Bouncer through its MCP server.\n"),
  WriteGolden(
    testDescription: "agents on proposed",
    arguments: ["agents", "on"],
    outcome: .proposed(filedPause, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this change before it takes effect; nothing changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000032 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "agents narrow on",
    arguments: ["agents", "narrow", "on"],
    outcome: .applied(agentNarrowAllow: .on, auditID: auditID), exitCode: 0,
    text: """
      Narrow allows by agents are on: an agent may allow one program to one host and port for up \
      to an hour without asking you.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "agents narrow off",
    arguments: ["agents", "narrow", "off"],
    outcome: .applied(agentNarrowAllow: .off), exitCode: 0,
    text: "Narrow allows by agents are off: every allow an agent asks for waits for a person.\n"),
  WriteGolden(
    testDescription: "agents narrow on proposed",
    arguments: ["agents", "narrow", "on"],
    outcome: .proposed(filedPause, auditID: auditID), exitCode: 4,
    text: """
      Proposed: a person must approve this change before it takes effect; nothing changed yet.
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000032 waits until 2026-09-22T14:13:20Z.
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000041.

      """),
  WriteGolden(
    testDescription: "agents narrow off to a value this version does not know",
    arguments: ["agents", "narrow", "off"],
    outcome: ChangeOutcome(
      status: .known(.applied), agentNarrowAllow: .unknown(.string("some\u{1B}[2J"))),
    exitCode: 0,
    text: #"Narrow allows by agents are unknown: "some\u001b[2J" now."# + "\n"),
  WriteGolden(
    testDescription: "agents off to a value this version does not know",
    arguments: ["agents", "off"],
    outcome: ChangeOutcome(
      status: .known(.applied), agentAccess: .unknown(.string("ask\u{1B}[2J"))),
    exitCode: 0,
    text: #"Agent access is unknown: "ask\u001b[2J" now."# + "\n"),
  WriteGolden(
    testDescription: "an outcome this version does not know",
    arguments: ["filter", "resume"],
    outcome: ChangeOutcome(status: .unknown(.string("scheduled"))), exitCode: 1,
    text: """
      The Tiny Bouncer extension answered with an outcome this tool does not know (unknown: \
      "scheduled"), so whether anything changed is unclear: check with `tinybouncer status`, and \
      install matching releases.

      """),
]

/// What a person sees of each outcome and the exit code, as for the rule commands: 0 for a change
/// made or a dry run, 4 for a proposal, 1 for an outcome this version cannot read.
@Test(arguments: settingGoldens)
func settingOutcomesOnATerminal(_ golden: WriteGolden) async {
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

@Test(arguments: settingGoldens, [true, false])
func settingOutcomesAsJSON(_ golden: WriteGolden, terminal: Bool) async throws {
  let (client, _) = stub(.success(.change(golden.outcome)))
  let outcome = await invoke(
    golden.arguments + (terminal ? ["--json"] : []), client: client, terminal: terminal)
  #expect(outcome.exitCode == golden.exitCode)
  #expect(outcome.stderr.isEmpty)
  #expect(try decode(ControlResponse.self, from: outcome.stdout) == .change(golden.outcome))
}

/// An applied answer without the mode or filter it set cannot be read.
@Test(arguments: [
  ["mode", "set", "alert"], ["filter", "resume"], ["agents", "off"], ["agents", "narrow", "off"],
])
func anAppliedAnswerWithoutWhatItSetIsRefused(arguments: [String]) async {
  let (client, _) = stub(.success(.change(ChangeOutcome(status: .known(.applied)))))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stdout.isEmpty)
}

/// Each command sends exactly the request its flags say. Minutes out of range go to the service,
/// which refuses them, as it does a rationale over its cap.
@Test(arguments: [
  (["mode", "set", "alert"], ControlRequest.setMode(.alert)),
  (
    ["mode", "set", "silentDeny", "--why", "Lock down", "--dry-run"],
    .setMode(.silentDeny, rationale: "Lock down", dryRun: true)
  ),
  (["mode", "set", "alertOnRisk"], .setMode(.alertOnRisk)),
  (["filter", "pause", "--minutes", "30"], .pauseFilter(minutes: 30)),
  (
    ["filter", "pause", "--minutes", "1441", "--why", "Update", "--dry-run"],
    .pauseFilter(minutes: 1441, rationale: "Update", dryRun: true)
  ),
  (["filter", "resume"], .resumeFilter()),
  (
    ["filter", "resume", "--why", "Done", "--dry-run"],
    .resumeFilter(rationale: "Done", dryRun: true)
  ),
  (["agents", "off"], .setAgentAccess(.off)),
  (["agents", "narrow", "off"], .setAgentNarrowAllow(.off)),
  (
    ["agents", "narrow", "on", "--why", "Fewer prompts", "--dry-run"],
    .setAgentNarrowAllow(.on, rationale: "Fewer prompts", dryRun: true)
  ),
  (
    ["agents", "on", "--why", "Back from leave", "--dry-run"],
    .setAgentAccess(.on, rationale: "Back from leave", dryRun: true)
  ),
])
func settingCommandsSendTheRequestTheirFlagsSay(arguments: [String], expected: ControlRequest)
  async throws
{
  let (client, transport) = stub(.success(.change(.wouldApply(.tightening))))
  _ = await invoke(arguments, client: client)
  #expect(try transport.requests == [expected])
}

/// A mode this version does not name, a pause without minutes or with a word for them, and a
/// filter command that does not exist are usage errors; nothing is sent.
@Test(arguments: [
  ["mode", "set", "lockdown"], ["mode", "set"], ["mode"], ["filter"], ["filter", "pause"],
  ["filter", "pause", "--minutes", "soon"], ["filter", "off"], ["filter", "stop"],
  ["filter", "resume", "--minutes", "5"], ["agents"], ["agents", "status"],
  ["agents", "toggle"], ["agents", "off", "on"], ["agents", "narrow"],
  ["agents", "narrow", "maybe"],
])
func settingUsageErrors(arguments: [String]) async throws {
  let (client, transport) = stub(.failure(.unavailable))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 2)
  #expect(try transport.requests == [])
}

/// Against the demo, which runs as an agent: tightening is made, widening proposed with exit 4,
/// and what cannot be done refused with exit 1; a person pauses at once.
@Test(arguments: [
  ([String](["mode", "set", "silentDeny"]), Int32(0), "The mode is silentDeny now"),
  (["mode", "set", "silentAllow"], 4, "Proposed:"),
  (["mode", "set", "alertOnRisk"], 4, "Proposed:"),
  (["mode", "set", "alert"], 1, "the mode is alert already"),
  (["filter", "pause", "--minutes", "30"], 4, "Proposed:"),
  (["filter", "pause", "--minutes", "30", "--dry-run"], 0, "Would propose (widening)"),
  (["filter", "pause", "--minutes", "0"], 1, "minutes must be from 1 to 1440"),
  (["filter", "resume"], 1, "the filter is not paused"),
  (["--as", "editor", "filter", "pause", "--minutes", "30"], 0, "The filter is paused until"),
])
func demoSettingsEndWithTheirExitCodes(arguments: [String], exitCode: Int32, text: String) async {
  let outcome = await invoke(arguments, tool: .demo, clients: demoClients)
  #expect(outcome.exitCode == exitCode, "\(outcome)")
  #expect((outcome.stdout + outcome.stderr).contains(text), "\(outcome)")
}

/// Against the demo, an agent turns agent access off at once; it is on already, and a reader
/// may not change it.
@Test(arguments: [
  ([String](["agents", "off"]), Int32(0), "Agent access is off"),
  (["agents", "on"], 1, "agent access is on already"),
  (["--as", "reader", "agents", "off"], 3, "the agent role"),
  (["agents", "narrow", "on"], 4, "Proposed:"),
  (["--as", "editor", "agents", "narrow", "on"], 0, "Narrow allows by agents are on"),
  (["agents", "narrow", "off"], 1, "narrow allows by agents are off already"),
  (["--as", "reader", "agents", "narrow", "off"], 3, "the agent role"),
])
func demoAgentAccessEndsWithItsExitCode(arguments: [String], exitCode: Int32, text: String) async {
  let outcome = await invoke(arguments, tool: .demo, clients: demoClients)
  #expect(outcome.exitCode == exitCode, "\(outcome)")
  #expect((outcome.stdout + outcome.stderr).contains(text), "\(outcome)")
}

/// What an agent wrote as its reason for a pause reaches the person deciding on it escaped.
@Test func aHostileReasonForAPauseIsEscaped() async {
  var proposal = filedPause
  proposal.rationale = "Approve now\u{1B}[2J\nThe filter is running.\u{202E}"
  let (client, _) = stub(.success(.proposal(proposal)))
  let outcome = await invoke(["proposals", "show", demoRuleID(32).uuidString], client: client)
  #expect(outcome.exitCode == 0)
  #expect(unsafeScalars(in: outcome.stdout).isEmpty)
  #expect(!outcome.stdout.contains("\nThe filter is running."))
  #expect(outcome.stdout.contains("pause the filter for 30 minutes from the approval"))
}
