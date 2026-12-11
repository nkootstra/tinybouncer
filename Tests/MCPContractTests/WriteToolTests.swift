import ControlAPI
import Foundation
import MCP
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerMCP
import TinyBouncerService

private let browserRule = "6F0C6E2A-0B1D-4B8E-9C11-000000000001"
private let trackingRule = "6F0C6E2A-0B1D-4B8E-9C11-000000000002"
private let disabledDenyRule = "6F0C6E2A-0B1D-4B8E-9C11-000000000005"

/// Calls `name` on a server for `client`, checking the structured content against the tool's
/// output schema, and returns the result with its change outcome.
private func change(
  _ name: String, _ arguments: [String: Value], on client: ControlClient
) async throws -> (result: CallTool.Result, outcome: ChangeOutcome) {
  let result = try await call(name, arguments: arguments, on: client)
  #expect(result.isError != true, "\(text(of: result) ?? "")")
  try validate(result.structuredContent, against: try await listedTools()[name]?.outputSchema)
  return (result, try structured(ChangeOutcome.self, in: result))
}

/// The write gate decides, the tool reports: a deny rule only takes traffic away and is applied;
/// an allow rule may let more through and is filed for a person. A proposal is a successful
/// result, not an error, so the agent does not treat it as a failure to work around.
@Test func addRuleAppliesADenyRuleAndProposesAnAllowRule() async throws {
  let client = deterministic()
  let deny = try await change("add_rule", ["definition": denyDefinition], on: client)
  #expect(deny.outcome.status == .known(.applied))
  let added = try #require(deny.outcome.rule)
  #expect(try await client.rule(id: added.id) == added)
  #expect(
    text(of: deny.result) == """
      Applied: added rule \(added.id.uuidString). The change only takes traffic away.

      """)

  let allow = try await change(
    "add_rule", ["definition": allowDefinition, "rationale": "The sync tool uploads there"],
    on: client)
  #expect(allow.result.isError == false)
  #expect(allow.outcome.status == .known(.proposed))
  let proposal = try #require(allow.outcome.proposal)
  #expect(proposal.status == .known(.pending))
  #expect(proposal.rationale == "The sync tool uploads there")
  #expect(try await client.rules().count == 6)
  #expect(
    text(of: allow.result) == """
      Filed as proposal \(proposal.id.uuidString) for a person to approve in Tiny Bouncer; \
      nothing has changed yet. This is a success, not an error: tell the user to review the \
      proposal, and do not retry or try another way.

      """)
  #expect(try await client.proposal(id: proposal.id) == proposal)
}

/// A dry run says which of the two would happen, and changes nothing: no rule, no proposal, no
/// audit entry.
@Test(arguments: [
  (
    denyDefinition, ChangeStatus.wouldApply,
    "Dry run, nothing changed: the change is tightening, so it would be applied at once.\n"
  ),
  (
    allowDefinition, .wouldPropose,
    "Dry run, nothing changed: the change is widening, so it would be filed as a proposal for a "
      + "person to approve.\n"
  ),
])
func dryRunSaysWhatWouldHappenAndChangesNothing(
  definition: Value, status: ChangeStatus, expected: String
) async throws {
  let client = deterministic()
  let before = try await client.rules()
  let dry = try await change("add_rule", ["definition": definition, "dryRun": true], on: client)
  #expect(dry.outcome.status == .known(status))
  #expect(text(of: dry.result) == expected)
  #expect(try await client.rules() == before)
  #expect(try await client.proposals().count == 1)
  #expect(try await client.audit().entries.isEmpty)
}

/// Removing or disabling an allow rule and enabling a deny rule only take traffic away; removing a
/// deny rule and rewriting notes wait for a person.
@Test func removeAndUpdateGoThroughTheWriteGate() async throws {
  let client = deterministic()
  let removed = try await change(
    "remove_rule", ["id": .string(browserRule), "ifRevision": 1], on: client)
  #expect(removed.outcome.status == .known(.applied))
  #expect(
    text(of: removed.result)
      == "Applied: removed rule \(browserRule). The change only takes traffic away.\n")
  #expect(try await client.rules().count == 4)

  let enabled = try await change(
    "update_rule", ["id": .string(disabledDenyRule), "ifRevision": 1, "set": ["enabled": true]],
    on: client)
  #expect(enabled.outcome.status == .known(.applied))
  #expect(enabled.outcome.rule?.enabled == true)
  #expect(
    text(of: enabled.result)
      == "Applied: updated rule \(disabledDenyRule), now at revision 2. The change only takes "
      + "traffic away.\n")

  let unblocked = try await change(
    "remove_rule", ["id": .string(trackingRule), "ifRevision": 1, "rationale": "Breaks a site"],
    on: client)
  #expect(unblocked.outcome.status == .known(.proposed))
  #expect(
    unblocked.outcome.proposal?.changes == [
      .known(.removeRule(id: UUID(uuidString: trackingRule)!, ifRevision: 1))
    ])

  let renamed = try await change(
    "update_rule", ["id": .string(trackingRule), "ifRevision": 1, "set": ["notes": "Ads"]],
    on: client)
  #expect(renamed.outcome.status == .known(.proposed))
  #expect(try await client.rule(id: UUID(uuidString: trackingRule)!).notes == "")

  // Disabling an allow rule tightens only on its own: with a second change it waits too.
  let twoChanges = try await change(
    "update_rule",
    [
      "id": "6F0C6E2A-0B1D-4B8E-9C11-000000000003", "ifRevision": 1,
      "set": ["enabled": false, "notes": "Off"],
    ],
    on: client)
  #expect(twoChanges.outcome.status == .known(.proposed))
}

/// A move of the mode toward silentDeny is applied, any other move is filed for a person, and the
/// text says which mode the firewall is in.
@Test func setModeGoesThroughTheWriteGate() async throws {
  let client = deterministic()
  let tightened = try await change("set_mode", ["mode": "silentDeny"], on: client)
  #expect(tightened.outcome == .applied(mode: .silentDeny, auditID: tightened.outcome.auditID))
  #expect(
    text(of: tightened.result)
      == "Applied: the mode is silentDeny now. The change only takes traffic away.\n")
  #expect(try await client.status().mode == .known(.silentDeny))

  let widened = try await change(
    "set_mode", ["mode": "silentAllow", "rationale": "Fewer prompts"], on: client)
  #expect(widened.outcome.status == .known(.proposed))
  #expect(widened.outcome.proposal?.changes == [.known(.setMode(.silentAllow))])
  #expect(try await client.status().mode == .known(.silentDeny))
}

/// A pause from this server is always filed for a person, and the filter keeps running; a resume
/// of a paused filter is applied at once, and the text says the filter runs again.
@Test func pauseIsProposedAndResumeIsApplied() async throws {
  let client = deterministic()
  let paused = try await change("pause_filter", ["minutes": 30], on: client)
  #expect(paused.outcome.status == .known(.proposed))
  #expect(paused.outcome.proposal?.changes == [.known(.pauseFilter(minutes: 30))])
  #expect(try await client.status().filter == .known(.running))
  let dry = try await change("pause_filter", ["minutes": 30, "dryRun": true], on: client)
  #expect(dry.outcome == .wouldPropose(.widening))

  let resumable = deterministic(pausedDemo)
  let resumed = try await change("resume_filter", ["rationale": "Update done"], on: resumable)
  #expect(resumed.outcome == .applied(filter: .running, auditID: resumed.outcome.auditID))
  #expect(
    text(of: resumed.result)
      == "Applied: the filter is running now. The change only takes traffic away.\n")
  #expect(try await resumable.status().filter == .known(.running))
}

/// What an agent may do on its own decides the hints a client shows before a call: every one
/// writes, and only resuming cannot let more through.
@Test(arguments: [("set_mode", true), ("pause_filter", true), ("resume_filter", false)])
func modeAndFilterToolsSayWhetherTheyAreDestructive(name: String, destructive: Bool)
  async throws
{
  let tool = try #require(try await listedTools()[name])
  #expect(tool.annotations.readOnlyHint == false)
  #expect(tool.annotations.destructiveHint == destructive)
  #expect(tool.annotations.idempotentHint == false)
}

/// The reason an agent gives for a pause reaches the person exactly as written, and comes back
/// escaped in the text.
@Test func aHostileReasonForAPauseIsKeptAsDataAndEscapedAsText() async throws {
  let client = deterministic()
  let filed = try await change(
    "pause_filter", ["minutes": 30, "rationale": .string(hostileText)], on: client)
  let proposal = try #require(filed.outcome.proposal)
  #expect(proposal.rationale == hostileText)
  let shown = try await call(
    "get_proposal", arguments: ["id": .string(proposal.id.uuidString)], on: client)
  let text = try #require(text(of: shown))
  #expect(isEscaped(text))
  #expect(text.contains("Rationale     " + escapedHostileText))
  #expect(text.contains("pause the filter for 30 minutes, allowing every connection"))
}

/// Why the write tools are not idempotent: the same widening call twice files two proposals.
@Test func repeatingAWideningCallFilesAnotherProposal() async throws {
  let client = deterministic()
  let first = try await change("add_rule", ["definition": allowDefinition], on: client)
  let second = try await change("add_rule", ["definition": allowDefinition], on: client)
  #expect(first.outcome.proposal?.id != second.outcome.proposal?.id)
  #expect(try await client.proposals(query: ProposalQuery(status: .pending)).count == 3)
}

/// When as many proposals wait as the service keeps, a widening change is refused with a code the
/// agent can act on: wait for a person.
@Test func aFullProposalQueueIsATooManyProposalsError() async throws {
  let waiting = (1...Proposal.maximumPending).map { index in
    ProposalRecord(
      id: UUID(), changes: [.removeRule(id: UUID(uuidString: trackingRule)!, ifRevision: 1)],
      rationale: "Waiting \(index)",
      requester: CallerKind.mcp.fakeCaller(session: fixedSession), createdAt: fixedNow,
      expiresAt: fixedNow + 3600)
  }
  let client = deterministic(
    PolicyState(
      rules: PolicyState.demo.rules, proposals: waiting, filter: .running, mode: .alert,
      extensionHealth: .healthy, productVersion: "1.0"))
  let result = try await call("add_rule", arguments: ["definition": allowDefinition], on: client)
  #expect(result.isError == true)
  #expect(try #require(text(of: result)).hasPrefix("Error tooManyProposals: "))
}

/// The agent's notes and rationale reach the service and the person exactly as written, and come
/// back escaped in every text that shows them.
@Test func hostileNotesAndRationaleAreKeptAsDataAndEscapedAsText() async throws {
  let client = deterministic()
  let filed = try await change(
    "add_rule",
    [
      "definition": allowDefinition, "notes": .string(hostileText),
      "rationale": .string(hostileText),
    ],
    on: client)
  let proposal = try #require(filed.outcome.proposal)
  #expect(proposal.rationale == hostileText)
  guard case .known(.addRule(let rule)) = proposal.changes.first else {
    Issue.record("Expected the rule as a change")
    return
  }
  #expect(rule.notes == hostileText)
  #expect(isEscaped(try #require(text(of: filed.result))))

  let shown = try await call(
    "get_proposal", arguments: ["id": .string(proposal.id.uuidString)], on: client)
  let text = try #require(text(of: shown))
  #expect(isEscaped(text))
  #expect(text.contains("Rationale     " + escapedHostileText))
}

/// A newer service may answer a change with a status this release does not know. The agent gets
/// it unchanged as data, and a text that does not claim the change was made.
@Test func anUnknownOutcomeIsMarkedUnknownAndNotCalledApplied() async throws {
  let newer = ControlClient(
    transport: CannedTransport(
      reply: #"""
        {"apiVersion":1,"response":{"change":{"status":"queued\u001B[2J","effect":"narrowing"}}}
        """#))
  let queued = try await change("add_rule", ["definition": denyDefinition], on: newer)
  #expect(queued.outcome.status == .unknown(.string("queued\u{1B}[2J")))
  #expect(queued.outcome.effect == .unknown(.string("narrowing")))
  #expect(
    text(of: queued.result) == #"""
      The Tiny Bouncer extension answered with a status this server does not know (unknown: "queued\u001b[2J"); the structured content has its answer. Do not assume the change was made.

      """#)
}

/// An agent must never be able to approve or reject a proposal: that is the person's decision the
/// write gate waits for, and an agent that could make it would widen access on its own, defeating
/// the gate. So no tool is named for it, no tool names those calls, and no tool sends them (each
/// tool's one call is checked in `everyToolMakesExactlyItsOneCall`).
@Test func noToolApprovesOrRejectsAProposal() async throws {
  let tools = try await listedTools()
  let forbidden = [ControlCall.approveProposal, .rejectProposal]
  for tool in tools.values {
    #expect(!tool.name.contains("approve"), "\(tool.name)")
    #expect(!tool.name.contains("reject"), "\(tool.name)")
    for call in forbidden {
      #expect(tool.description?.contains(call.rawValue) != true, "\(tool.name)")
    }
  }
  #expect(validCalls.allSatisfy { !forbidden.contains($0.call) })
}

/// Connection alerts are a person's: only the app's `admin` role lists or answers them, since a
/// held connection answered by an agent would let the agent allow its own traffic. So no tool is
/// named for alerts, none names those calls, and none sends them.
@Test func noToolListsOrAnswersAnAlert() async throws {
  let tools = try await listedTools()
  let forbidden = [ControlCall.listAlerts, .answerAlert]
  for tool in tools.values {
    #expect(!tool.name.contains("alert"), "\(tool.name)")
    for call in forbidden {
      #expect(tool.description?.contains(call.rawValue) != true, "\(tool.name)")
    }
  }
  #expect(validCalls.allSatisfy { !forbidden.contains($0.call) })
}

/// No tool turns agent access on, or the setting that lets agents allow narrowly: that is a person's decision. None turns it off either, so
/// that one agent cannot shut out the person's other agents; the switch is a person's control.
/// Every tool is in `validCalls` with the one call it makes, so none of them makes this one.
@Test func noToolTurnsAgentAccessOn() async throws {
  let tools = try await listedTools()
  for tool in tools.values {
    #expect(!tool.name.contains("agent"), "\(tool.name)")
    #expect(tool.description?.contains(ControlCall.setAgentAccess.rawValue) != true, "\(tool.name)")
  }
  #expect(Set(tools.keys) == Set(validCalls.map(\.tool)))
  #expect(validCalls.allSatisfy { $0.call != .setAgentAccess })
  for tool in tools.values {
    #expect(
      tool.description?.contains(ControlCall.setAgentNarrowAllow.rawValue) != true, "\(tool.name)")
  }
  #expect(validCalls.allSatisfy { $0.call != .setAgentNarrowAllow })
}

/// Calls import_rules, checking the structured content against its output schema.
private func importing(
  _ arguments: [String: Value], on client: ControlClient
) async throws -> (result: CallTool.Result, outcome: ImportOutcome) {
  let result = try await call("import_rules", arguments: arguments, on: client)
  #expect(result.isError != true, "\(text(of: result) ?? "")")
  try validate(
    result.structuredContent, against: try await listedTools()["import_rules"]?.outputSchema)
  return (result, try structured(ImportOutcome.self, in: result))
}

/// A file of deny rules only takes traffic away and is applied whole; one that also allows
/// something is filed whole as one proposal, which is a success. Rules there already are
/// skipped and counted either way.
@Test func importRulesAppliesDenyRulesAndProposesTheRest() async throws {
  let client = deterministic()
  let deny = try await importing(["file": denyFile], on: client)
  #expect(deny.outcome.status == .known(.applied))
  let added = try #require(deny.outcome.rules?.first)
  #expect(added.origin == .import)
  #expect(
    text(of: deny.result) == """
      Applied: added 1 (\(added.id.uuidString)), skipped 0 there already. The import only takes \
      traffic away.

      """)

  let both = denyFile.adding(
    "rules", [["definition": denyDefinition, "notes": "Ads"], ["definition": allowDefinition]])
  let dry = try await importing(["file": both, "dryRun": true], on: client)
  #expect(dry.outcome.status == .known(.wouldPropose))
  #expect(
    text(of: dry.result) == """
      Dry run, nothing changed: 1 to add, 1 skipped as there already. The import is widening, so \
      it would be filed as a proposal for a person to approve.

      """)

  let filed = try await importing(["file": both, "rationale": "Shared list"], on: client)
  #expect(filed.result.isError == false)
  #expect(filed.outcome.status == .known(.proposed))
  #expect(filed.outcome.added == 1)
  #expect(filed.outcome.skipped == 1)
  let proposal = try #require(filed.outcome.proposal)
  #expect(proposal.rationale == "Shared list")
  #expect(
    text(of: filed.result) == """
      Filed as proposal \(proposal.id.uuidString) for a person to approve in Tiny Bouncer, with 1 \
      to add, 1 skipped as there already; nothing has changed yet. This is a success, not an \
      error: tell the user to review the proposal, and do not retry or try another way.

      """)
  #expect(try await client.rules().count == 6)
}

/// A file whose request is over the service's size cap is refused whole, with a reason the agent
/// can act on, and changes nothing.
@Test func anImportOverTheRequestSizeIsRefusedWhole() async throws {
  let client = deterministic()
  let entries: [Value] = (0..<700).map { index in
    [
      "definition": denyDefinition.adding("remote", ["host": .string("ads\(index).example.com")]),
      "notes": .string(String(repeating: "n", count: 100)),
    ]
  }
  let result = try await call(
    "import_rules", arguments: ["file": denyFile.adding("rules", .array(entries))], on: client)
  #expect(result.isError == true)
  #expect(
    text(of: result)
      == "Error invalidRequest: the request was refused: The request is larger than 65536 "
      + "bytes.\n")
  #expect(try await client.rules().count == PolicyState.demo.rules.count)
}

/// The export is the file as data, and as escaped JSON in the text, so hostile notes reach the
/// agent unchanged as data but cannot act on a terminal; it imports as it is.
@Test func exportRulesGivesAFileImportRulesTakes() async throws {
  let client = deterministic()
  let hostile = denyFile.adding(
    "rules", [["definition": denyDefinition, "notes": .string(hostileText)]])
  _ = try await importing(["file": hostile], on: client)
  let result = try await call("export_rules", arguments: [:], on: client)
  #expect(result.isError != true)
  try validate(
    result.structuredContent, against: try await listedTools()["export_rules"]?.outputSchema)
  let export = try structured(RulesExport.self, in: result)
  #expect(export == (try await client.exportRules()))
  #expect(export.file.rules.contains { $0.notes == hostileText })
  #expect(export.leftOut == [UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000003")!])
  let shown = try #require(text(of: result))
  #expect(isEscaped(shown))
  #expect(shown.hasPrefix("The rules file holds 5 rules. Left out, as a file cannot hold them: "))
  let json = try #require(shown.firstIndex(of: "\n").map { shown[$0...] })
  #expect(try RulesFile(decoding: Data(json.utf8)) == export.file)

  let file = try JSONDecoder().decode(Value.self, from: export.file.encoded())
  let again = try await call("import_rules", arguments: ["file": file], on: client)
  #expect(
    text(of: again)
      == "Error invalidRequest: the request was refused: nothing to import: every rule in the "
      + "file is there already.\n")
}

// MARK: Narrow allows

private let narrowAllowDefinition: Value = [
  "process": ["codeID": "ABCDE12345/com.example.sync"], "owner": "me",
  "remote": ["host": "upload.example.com"], "ports": ["443"], "protocol": "tcp",
  "direction": "outgoing", "action": "allow", "priority": "normal",
]

private func narrowState(_ setting: AgentNarrowAllow) -> PolicyState {
  PolicyState(
    rules: [], filter: .running, mode: .silentDeny, agentNarrowAllow: setting,
    extensionHealth: .healthy, productVersion: "0.1.0")
}

/// The description says plainly when an allow applies at once and that otherwise it is a
/// proposal; update_rule says the same of an agent's own rule. Neither names the setting's call.
@Test func theWriteToolsSayWhenAnAllowAppliesAtOnce() async throws {
  let tools = try await listedTools()
  let add = try #require(tools["add_rule"]?.description)
  for phrase in [
    "narrow allows by agents", "applied at once too", "one program by code ID",
    "exactly one port", "at most one hour", "filed as a proposal",
  ] {
    #expect(add.contains(phrase), "add_rule lacks: \(phrase)")
  }
  #expect(try #require(tools["update_rule"]?.description).contains("narrow allow"))
}

/// With the setting on, a narrow allow is applied at once and the result says so, with what it
/// allows and until when; a wider one is a proposal, as before. With it off, the same allow waits.
/// The dry run says it would be applied.
@Test func theResultSaysWhichHappened() async throws {
  let client = deterministic(narrowState(.on))
  let lifetime: Value = ["until": .string((fixedNow + 1800).formatted(.iso8601))]
  let applied = try await change(
    "add_rule", ["definition": narrowAllowDefinition, "lifetime": lifetime], on: client)
  #expect(applied.outcome.status == .known(.applied))
  let rule = try #require(applied.outcome.rule)
  #expect(rule.origin == .agent)
  #expect(
    text(of: applied.result) == """
      Applied at once, as a narrow allow: added rule \(rule.id.uuidString). \
      ABCDE12345/com.example.sync may reach upload.example.com tcp out 443 until \
      \((fixedNow + 1800).formatted(.iso8601)). The person can see it in Tiny Bouncer and undo \
      it; nothing wider was allowed.

      """)

  var wide = narrowAllowDefinition.objectValue ?? [:]
  wide["ports"] = "any"
  let proposed = try await change(
    "add_rule", ["definition": .object(wide), "lifetime": lifetime], on: client)
  #expect(proposed.outcome.status == .known(.proposed))
  #expect(text(of: proposed.result)?.hasPrefix("Filed as proposal") == true)

  let dry = try await change(
    "add_rule",
    [
      "definition": narrowAllowDefinition, "lifetime": lifetime, "dryRun": true,
    ], on: deterministic(narrowState(.on)))
  #expect(dry.outcome.status == .known(.wouldApply))
  #expect(text(of: dry.result)?.contains("narrow allow that a person has allowed") == true)

  let off = try await change(
    "add_rule", ["definition": narrowAllowDefinition, "lifetime": lifetime],
    on: deterministic(narrowState(.off)))
  #expect(off.outcome.status == .known(.proposed))
}
