import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

// `proposals list`, `show`, `approve` and `reject`.

private let demoProposalID = "6F0C6E2A-0B1D-4B8E-9C11-000000000101"

private let demoProposals = """
  ID                                    STATUS   REQUESTED BY   CREATED               EXPIRES               CHANGES
  6F0C6E2A-0B1D-4B8E-9C11-000000000101  pending  example-agent  2026-01-01T05:00:00Z  2099-01-01T00:00:00Z  add allow rule

  """

private let demoProposal = """
  ID            6F0C6E2A-0B1D-4B8E-9C11-000000000101
  Status        pending
  Requested by  example-agent
  Created at    2026-01-01T05:00:00Z
  Expires at    2099-01-01T00:00:00Z

  Reason given by example-agent:
    Fictional demo proposal: the example backup tool uploads to backup.example.org.

  Change 1 of 1: add a rule
  ACTION  PRIORITY  STATE   PROCESS                        OWNER  REMOTE              TRAFFIC      LIFETIME  NOTES
  allow             active  /usr/local/bin/example-backup  me     backup.example.org  tcp out 443  forever   Nightly backup

  """

@Test(arguments: [
  (["proposals", "list"], demoProposals),
  (["proposals", "list", "--status", "pending"], demoProposals),
  (["proposals", "list", "--status", "expired"], "No proposals.\n"),
  (["proposals", "show", demoProposalID.lowercased()], demoProposal),
])
func proposalsOnATerminal(arguments: [String], expected: String) async {
  let outcome = await invoke(arguments)
  #expect(outcome.exitCode == 0)
  #expect(outcome.stdout == expected)
  #expect(outcome.stderr.isEmpty)
}

@Test func proposalsAsJSON() async throws {
  let list = await invoke(["proposals", "list"], terminal: false)
  #expect(list.exitCode == 0)
  #expect(
    try decode(ControlResponse.self, from: list.stdout) == .proposals(try await demo.proposals()))

  let show = await invoke(["proposals", "show", demoProposalID, "--json"])
  #expect(show.exitCode == 0)
  let id = try #require(UUID(uuidString: demoProposalID))
  #expect(
    try decode(ControlResponse.self, from: show.stdout)
      == .proposal(try await demo.proposal(id: id)))
}

@Test(arguments: [
  (["proposals", "list"], ControlRequest.listProposals(ProposalQuery())),
  (
    ["proposals", "list", "--status", "rejected"], .listProposals(ProposalQuery(status: .rejected))
  ),
  (["proposals", "show", demoProposalID], .getProposal(id: UUID(uuidString: demoProposalID)!)),
  (
    ["proposals", "reject", demoProposalID], .rejectProposal(id: UUID(uuidString: demoProposalID)!)
  ),
])
func proposalCommandsSendOneRequest(arguments: [String], expected: ControlRequest) async throws {
  let (client, transport) = stub(.failure(.notFound))
  let outcome = await invoke(arguments, client: client)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stderr.contains("`tinybouncer proposals list`"))
  #expect(try transport.requests == [expected])
}

private let ruleID = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000004")!

private let denyEverything = RuleDefinition(
  process: .any, owner: .anyone, remote: .any, ports: .any, protocol: .any, direction: .both,
  action: .deny, priority: .high)

/// A proposal holding every kind of change, and one this version cannot read.
private let mixedProposal: Proposal = {
  var proposal = Proposal(
    id: UUID(uuidString: demoProposalID)!,
    changes: [
      .updateRule(
        id: ruleID, ifRevision: 3,
        set: RuleUpdate(
          definition: denyEverything, lifetime: .until(Date(timeIntervalSince1970: 1_800_000_000)),
          enabled: false, notes: "Paused")),
      .removeRule(id: ruleID, ifRevision: 4),
      .setMode(.silentAllow),
      .pauseFilter(minutes: 30),
      .resumeFilter,
    ],
    rationale: "", requestedBy: "example-agent", status: .rejected,
    createdAt: Date(timeIntervalSince1970: 1_790_000_000),
    expiresAt: Date(timeIntervalSince1970: 1_790_086_400), resolvedBy: "cli",
    resolvedAt: Date(timeIntervalSince1970: 1_790_003_600))
  proposal.changes.append(
    .unknown(.object(["kind": .string("setProfile"), "profile": .string("Work")])))
  return proposal
}()

@Test func everyKindOfChangeIsShownInFull() async {
  let (client, _) = stub(.success(.proposal(mixedProposal)))
  let outcome = await invoke(["proposals", "show", demoProposalID], client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout == """
      ID            6F0C6E2A-0B1D-4B8E-9C11-000000000101
      Status        rejected
      Requested by  example-agent
      Created at    2026-09-21T14:13:20Z
      Expires at    2026-09-22T14:13:20Z
      Resolved by   cli
      Resolved at   2026-09-21T15:13:20Z

      Reason given by example-agent:
        (none given)

      Change 1 of 6: update rule 6F0C6E2A-0B1D-4B8E-9C11-000000000004, at revision 3
      Set state     disabled
      Set lifetime  until 2027-01-15T08:00:00Z
      Set notes     Paused
      Set the definition to:
      ACTION  PRIORITY  PROCESS  OWNER   REMOTE  TRAFFIC
      deny    high      any      anyone  any     any in+out any

      Change 2 of 6: remove rule 6F0C6E2A-0B1D-4B8E-9C11-000000000004, at revision 4

      Change 3 of 6: set the mode to silentAllow: a connection no rule covers, or that an ask rule covers, is meant to be allowed; this build does not enforce modes yet and allows and logs it

      Change 4 of 6: pause the filter for 30 minutes from the approval: every connection is allowed until then

      Change 5 of 6: resume the filter: the rules and the mode decide again

      Change 6 of 6: unknown change, which this version cannot read:
        {"kind":"setProfile","profile":"Work"}

      This version cannot show everything this proposal would change, so `proposals approve` refuses it.

      """)

  let list = await invoke(
    ["proposals", "list"],
    client: ControlClient(transport: StubTransport(result: .success(.proposals([mixedProposal])))))
  #expect(
    list.stdout.hasSuffix(
      "rejected  example-agent  2026-09-21T14:13:20Z  2026-09-22T14:13:20Z  unknown change, update rule, remove rule, set mode silentAllow, …\n"
    ))

  var filter = mixedProposal
  filter.changes = [.known(.pauseFilter(minutes: 30)), .known(.resumeFilter)]
  let filterList = await invoke(
    ["proposals", "list"],
    client: ControlClient(transport: StubTransport(result: .success(.proposals([filter])))))
  #expect(filterList.stdout.hasSuffix("  pause filter 30 min, resume filter\n"))
}

/// Approving a proposal this version cannot show in full is refused before `approveProposal` is
/// sent: a person would approve more than they saw.
@Test(arguments: [true, false])
func approveRefusesWhatItCannotShow(terminal: Bool) async throws {
  let transport = ScriptedTransport([
    .getProposal: .success(.proposal(mixedProposal)),
    .approveProposal: .failure(.unavailable),
  ])
  let outcome = await invoke(
    ["proposals", "approve", demoProposalID], client: ControlClient(transport: transport),
    terminal: terminal)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stdout.isEmpty)
  #expect(transport.requests == [.getProposal(id: mixedProposal.id)])
  if terminal {
    #expect(outcome.stderr.contains("cannot show you everything approving would change"))
  } else {
    guard case .invalidRequest(let reason) = try decode(ControlError.self, from: outcome.stderr)
    else {
      Issue.record("Not invalidRequest: \(outcome.stderr)")
      return
    }
    #expect(reason.contains("cannot read"))
  }
}

private let approvedRule = Rule(
  id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000051")!,
  definition: RuleDefinition(
    process: .path("/usr/local/bin/example-backup"), owner: .me,
    remote: .host("backup.example.org"),
    ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: .allow,
    priority: .normal),
  lifetime: .forever, enabled: true, origin: .agent, notes: "Nightly backup",
  createdBy: "example-agent", createdAt: Date(timeIntervalSince1970: 1_790_003_600))

private func resolved(_ status: ProposalStatus) -> Proposal {
  var proposal = mixedProposal
  proposal.changes = [.known(.addRule(NewRule(definition: approvedRule.definition)))]
  proposal.status = .known(status)
  return proposal
}

@Test func approveMakesTheChangesItShowed() async throws {
  let resolution = ProposalResolution(
    proposal: resolved(.approved), rules: [approvedRule],
    auditID: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000061")!)
  let transport = ScriptedTransport([
    .getProposal: .success(.proposal(resolved(.pending))),
    .approveProposal: .success(.resolution(resolution)),
  ])
  let client = ControlClient(transport: transport)
  let outcome = await invoke(["proposals", "approve", demoProposalID], client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout == """
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000101 is approved now. Rules it changed:
      ID                                    ACTION  PRIORITY  STATE   PROCESS                        REMOTE              TRAFFIC      ORIGIN  NOTES
      6F0C6E2A-0B1D-4B8E-9C11-000000000051  allow             active  /usr/local/bin/example-backup  backup.example.org  tcp out 443  agent   Nightly backup
      Audit entry 6F0C6E2A-0B1D-4B8E-9C11-000000000061.

      """)
  let id = mixedProposal.id
  #expect(transport.requests == [.getProposal(id: id), .approveProposal(id: id)])

  let json = await invoke(["proposals", "approve", demoProposalID, "--json"], client: client)
  #expect(json.exitCode == 0)
  #expect(try decode(ControlResponse.self, from: json.stdout) == .resolution(resolution))
}

/// A change of the mode or the filter acts on no rule, so the answer lists none; the text says
/// what was set rather than that nothing changed.
@Test func approvingAModeChangeSaysWhatItSet() async throws {
  var approved = resolved(.approved)
  approved.changes = [
    .known(.setMode(.silentDeny)), .known(.pauseFilter(minutes: 15)), .known(.resumeFilter),
  ]
  var pending = approved
  pending.status = .known(.pending)
  let client = ControlClient(
    transport: ScriptedTransport([
      .getProposal: .success(.proposal(pending)),
      .approveProposal: .success(.resolution(ProposalResolution(proposal: approved, rules: []))),
    ]))
  let outcome = await invoke(["proposals", "approve", demoProposalID], client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout == """
      Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000101 is approved now.
      The mode is silentDeny now.
      The filter is paused for 15 minutes from the approval.
      The filter is running now.

      """)
}

/// A proposal to let agents back in says so in the list, in full and once approved: it is what
/// a person reads when deciding.
@Test func aProposalToTurnAgentAccessOnSaysSo() async throws {
  var pending = resolved(.pending)
  pending.changes = [.known(.setAgentAccess(.on))]
  let list = await invoke(
    ["proposals", "list"],
    client: ControlClient(transport: StubTransport(result: .success(.proposals([pending])))))
  #expect(list.stdout.hasSuffix("  turn agent access on\n"), "\(list)")

  let (showClient, _) = stub(.success(.proposal(pending)))
  let show = await invoke(["proposals", "show", demoProposalID], client: showClient)
  #expect(
    show.stdout.hasSuffix(
      """
      Change 1 of 1: turn agent access on: AI agents may use Tiny Bouncer through its MCP server again

      """), "\(show)")

  var approved = pending
  approved.status = .known(.approved)
  let client = ControlClient(
    transport: ScriptedTransport([
      .getProposal: .success(.proposal(pending)),
      .approveProposal: .success(.resolution(ProposalResolution(proposal: approved, rules: []))),
    ]))
  let outcome = await invoke(["proposals", "approve", demoProposalID], client: client)
  #expect(outcome.exitCode == 0)
  #expect(outcome.stdout.hasSuffix("is approved now.\nAgent access is on now.\n"), "\(outcome)")
}

@Test func rejectChangesNothing() async throws {
  let resolution = ProposalResolution(proposal: resolved(.rejected), rules: [])
  let (client, _) = stub(.success(.resolution(resolution)))
  let outcome = await invoke(["proposals", "reject", demoProposalID], client: client)
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout
      == "Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000101 is rejected now. Nothing was changed.\n")
  let json = await invoke(["proposals", "reject", demoProposalID], client: client, terminal: false)
  #expect(try decode(ControlResponse.self, from: json.stdout) == .resolution(resolution))
}

/// The demo's commands run as an agent, which may not decide a proposal; a decided proposal
/// cannot be decided again.
@Test(arguments: [
  (["proposals", "approve", demoProposalID], 3, "needs the editor role"),
  (["proposals", "reject", demoProposalID], 3, "needs the editor role"),
  (["proposals", "approve", "6F0C6E2A-0B1D-4B8E-9C11-000000000999"], 1, "Not found"),
])
func demoDecisionsEndWithTheirExitCodes(arguments: [String], exitCode: Int32, text: String) async {
  let outcome = await invoke(arguments, client: ControlClient.fake(.cli))
  #expect(outcome.exitCode == exitCode)
  #expect(outcome.stdout.isEmpty)
  #expect(outcome.stderr.contains(text))
}

@Test func aDecidedProposalIsNotPending() async {
  let client = ControlClient(
    transport: ScriptedTransport([
      .getProposal: .success(.proposal(resolved(.approved))),
      .approveProposal: .failure(.notPending(status: .known(.approved))),
    ]))
  let outcome = await invoke(["proposals", "approve", demoProposalID], client: client)
  #expect(outcome.exitCode == 1)
  #expect(outcome.stderr.contains("proposal is approved already"))
}

@Test(arguments: [
  ["proposals"], ["proposals", "show"], ["proposals", "approve", "101"],
  ["proposals", "list", "--status", "waiting"],
  ["proposals", "reject", demoProposalID, "--why", "x"],
])
func proposalUsageErrors(arguments: [String]) async {
  let outcome = await invoke(arguments)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stderr.contains("Usage: tinybouncer"))
}

/// A proposal's rationale, its requester's name, the notes of the rule it adds and a change from a
/// newer release are the requester's text: escaped and cut short on a terminal, labelled as
/// theirs, and unchanged in JSON.
@Test func hostileProposalTextIsEscaped() async throws {
  var proposal = Proposal(
    id: UUID(uuidString: demoProposalID)!,
    changes: [
      .addRule(
        NewRule(
          definition: approvedRule.definition,
          notes: "Approve me\u{1B}[2J\u{1B}[H\nReason given by a person: fine"))
    ],
    rationale: "Routine.\n\nReason given by your admin:\u{202E} approve\u{07}"
      + String(repeating: "!", count: 2000),
    requestedBy: "agent\u{1B}]0;admin\u{07}", status: .pending,
    createdAt: Date(timeIntervalSince1970: 1_790_000_000),
    expiresAt: Date(timeIntervalSince1970: 1_790_086_400))
  proposal.status = .unknown(.string("with\u{9B}drawn"))
  proposal.changes.append(.unknown(.string("\u{1B}[31mharmless\u{9B}0m\u{202E}")))
  for arguments in [["proposals", "show", demoProposalID], ["proposals", "list"]] {
    let response: ControlResponse =
      arguments[1] == "show" ? .proposal(proposal) : .proposals([proposal])
    let (client, _) = stub(.success(response))
    let human = await invoke(arguments, client: client)
    #expect(human.exitCode == 0)
    #expect(unsafeScalars(in: human.stdout).isEmpty)
    #expect(human.stdout.contains(#"agent\u{1B}]0;admin\u{7}"#))
    #expect(human.stdout.contains(#"unknown: "with\u{9B}drawn""#))
    #expect(human.stdout.contains("unknown change"))
    #expect(!human.stdout.contains("\nReason given by a person"))
    #expect(!human.stdout.contains("\nReason given by your admin"))
    #expect(human.stdout.split(separator: "\n").allSatisfy { $0.unicodeScalars.count < 700 })

    let json = await invoke(arguments + ["--json"], client: client)
    #expect(unsafeScalars(in: json.stdout).isEmpty)
    #expect(try decode(ControlResponse.self, from: json.stdout) == response)
  }
}
