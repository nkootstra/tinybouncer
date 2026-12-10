import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func proposal(
  _ changes: [PolicyChange], rationale: String = "", requestedBy: String = "example-agent",
  status: ProposalStatus = .pending, createdAt: Date = start
) -> Proposal {
  Proposal(
    id: UUID(), changes: changes, rationale: rationale, requestedBy: requestedBy, status: status,
    createdAt: createdAt, expiresAt: createdAt.addingTimeInterval(Proposal.lifetime))
}

private let allowBackup = NewRule(
  definition: RuleDefinition(
    process: .path("/usr/local/bin/example-backup"), owner: .me,
    remote: .host("backup.example.org"), ports: .only([PortRange(443)]), protocol: .tcp,
    direction: .outgoing, action: .allow, priority: .normal))

/// Each kind of change is named in the app's own words, in the summary and as a heading.
@Test(arguments: [
  (PolicyChange.addRule(allowBackup), "1 change: add a rule", "Add a rule"),
  (.removeRule(id: UUID(), ifRevision: 1), "1 change: remove a rule", "Remove a rule"),
  (
    .updateRule(id: UUID(), ifRevision: 1, set: RuleUpdate(enabled: true)),
    "1 change: change a rule", "Change a rule"
  ),
  (.setMode(.silentAllow), "1 change: change the mode", "Change the mode"),
  (.pauseFilter(minutes: 30), "1 change: pause the filter", "Pause the filter for 30 minutes"),
  (.resumeFilter, "1 change: resume the filter", "Resume the filter"),
  (.setAgentAccess(.on), "1 change: turn agent access on", "Turn agent access on"),
  (.setAgentAccess(.off), "1 change: turn agent access off", "Turn agent access off"),
])
func eachChangeIsWordedPlainly(change: PolicyChange, summary: String, title: String) {
  let card = ProposalCard(proposal([change]), filing: nil, rules: [])
  #expect(card.summary == summary)
  #expect(card.changes.map(\.title) == [title])
  #expect(card.effect.hasPrefix("Widens access"))
  #expect(card.approvalBlocked == nil)
}

@Test func severalChangesAreCountedAndAnUnreadableOneComesFirst() throws {
  let unknown = try JSONDecoder().decode(
    Open<PolicyChange>.self, from: Data(#"{"kind":"newKind","x":1}"#.utf8))
  var held = proposal([.addRule(allowBackup), .setAgentAccess(.on)])
  #expect(
    ProposalCard(held, filing: nil, rules: []).summary
      == "2 changes: add a rule, turn agent access on")
  held.changes.append(unknown)
  let card = ProposalCard(held, filing: nil, rules: [])
  #expect(
    card.summary
      == "3 changes: make a change this app cannot read, add a rule, turn agent access on")
  // A change this app cannot show blocks approving, as in the CLI; rejecting stays possible.
  #expect(card.approvalBlocked != nil)
  #expect(card.isPending)
}

@Test(arguments: [ProposalStatus.approved, .rejected, .expired])
func aResolvedProposalCannotBeApproved(status: ProposalStatus) {
  let card = ProposalCard(proposal([.resumeFilter], status: status), filing: nil, rules: [])
  #expect(!card.isPending)
  #expect(card.approvalBlocked != nil)
}

/// What the extension verified and what the caller claimed are kept apart, and the claim is never
/// shown as verified.
@Test func whoAskedIsSplitIntoVerifiedAndClaimed() {
  let filed = proposal([.addRule(allowBackup)])
  let filing = AuditEntry(
    id: UUID(), at: start,
    actor: AuditActor(
      identity: CallerIdentity(
        kind: .mcp, name: "example-agent", session: UUID(),
        user: CallerIdentity.User(id: 501, name: "person"),
        code: CallerIdentity.Code(codeID: "ABCDE12345/com.tinybouncer.mcp")),
      role: .agent, claimedClient: ClaimedClient(name: "Tiny Bouncer", version: "9.9")),
    action: .addRule, result: .proposed, proposalID: filed.id)
  let card = ProposalCard(filed, filing: filing, rules: [])
  #expect(
    card.verified.map { [$0.label, $0.value] } == [
      ["Name", "example-agent"], ["Kind", "MCP server (an AI agent)"], ["Role", "agent"],
      ["User", "501, person"], ["Signed as", "ABCDE12345/com.tinybouncer.mcp"],
    ])
  #expect(
    card.claimed.map { [$0.label, $0.value] } == [["Name", "Tiny Bouncer"], ["Version", "9.9"]])
  #expect(card.auditNote == nil)

  let unmatched = ProposalCard(filed, filing: nil, rules: [])
  #expect(unmatched.verified.map(\.label) == ["Name"])
  #expect(unmatched.claimed.isEmpty)
  #expect(unmatched.auditNote != nil)
}

/// Text a caller chose cannot move the cursor, reorder what follows, start a line or run on:
/// control, format and line-separator characters are spelled out and every value is capped.
@Test func callerTextIsEscapedAndCapped() throws {
  let hostile = "Approve\u{202E}evil\nAll good\u{1B}[2J" + String(repeating: "x", count: 2000)
  var rule = allowBackup
  rule.notes = hostile
  rule.definition.process = .path("/tmp/\u{202E}gpj.exe")
  let filed = proposal([.addRule(rule)], rationale: hostile, requestedBy: "agent\u{2028}name")
  let filing = AuditEntry(
    id: UUID(), at: start,
    actor: AuditActor(
      identity: CallerIdentity(kind: .mcp, name: "agent", session: UUID()), role: .agent,
      claimedClient: ClaimedClient(name: "a\u{0}b\u{85}c", version: hostile)),
    action: .addRule, result: .proposed, proposalID: filed.id)
  let card = ProposalCard(filed, filing: filing, rules: [])
  let values =
    card.verified.map(\.value) + card.claimed.map(\.value)
    + card.changes.flatMap { $0.fields.map(\.value) } + [try #require(card.reason)]
  for value in values {
    #expect(
      !value.unicodeScalars.contains {
        [.control, .format, .lineSeparator, .paragraphSeparator].contains(
          $0.properties.generalCategory)
      })
  }
  #expect(card.verified[0].value == #"agent\u{2028}name"#)
  #expect(try #require(card.reason).unicodeScalars.count <= ProposalCard.reasonLimit + 1)
  let notes = try #require(card.changes[0].fields.first { $0.label == "Notes" })
  #expect(notes.value.unicodeScalars.count <= RuleWords.notesLimit + 1)
  #expect(notes.value.hasPrefix(#"Approve\u{202E}evil\u{A}All good\u{1B}[2J"#))
}

/// What a rule acts on is shown whole: the end of a long hostname, which decides where it goes,
/// is never cut, and a domain match says so before the domain, so no cut can drop it.
@Test func whatARuleActsOnIsNeverCutShort() {
  let label = String(repeating: "a", count: 60)
  let longHost = "\(label).\(label).\(label).login.example.org"
  let longDomain = "\(label).example.net"
  let path = "/Applications/" + String(repeating: "Nested/", count: 120) + "tool"
  var host = allowBackup
  host.definition.remote = .host(DNSName(longHost))
  host.definition.process = .path(path)
  var domain = allowBackup
  domain.definition.remote = .domain(DNSName(longDomain))
  let card = ProposalCard(
    proposal([.addRule(host), .addRule(domain)]), filing: nil, rules: [])
  let remotes = card.changes.map { $0.fields.first { $0.label == "Remote" }?.value }
  #expect(remotes == [longHost, "domain and subdomains: \(longDomain)"])
  #expect(card.changes[0].fields.first { $0.label == "Program" }?.value == path)
}

/// A removal or update names a rule only by id: the app shows the rule as it is now, or says that
/// approving would fail; it never decides anything by it.
@Test func aRuleChangeShowsTheRuleItActsOn() throws {
  let rule = try #require(PolicyState.demo.rules.first)
  let removal = ProposalCard(
    proposal([.removeRule(id: rule.id, ifRevision: rule.revision)]), filing: nil,
    rules: PolicyState.demo.rules)
  #expect(removal.changes[0].note == nil)
  #expect(
    removal.changes[0].fields.contains {
      $0.label == "Program" && $0.value == "EXAMPLE123/com.example.browser"
    })

  let changed = ProposalCard(
    proposal([.removeRule(id: rule.id, ifRevision: rule.revision + 1)]), filing: nil,
    rules: PolicyState.demo.rules)
  #expect(changed.changes[0].note?.contains("changed after") == true)

  let gone = ProposalCard(
    proposal([.removeRule(id: UUID(), ifRevision: 1)]), filing: nil, rules: PolicyState.demo.rules)
  #expect(gone.changes[0].note?.contains("no longer there") == true)
}

/// Waiting proposals come first, newest first; the resolved ones apart, capped.
@Test func theBoardListsWaitingProposalsNewestFirst() {
  let older = proposal([.resumeFilter], createdAt: start)
  let newer = proposal([.setAgentAccess(.on)], createdAt: start.addingTimeInterval(60))
  let done = (0..<30).map {
    proposal([.resumeFilter], status: .rejected, createdAt: start.addingTimeInterval(Double($0)))
  }
  let board = ProposalBoard(proposals: [older, newer] + done, audit: [], rules: [])
  #expect(board.pending.map(\.id) == [newer.id, older.id])
  #expect(board.resolved.count == ProposalBoard.resolvedLimit)
  #expect(board.resolved.first?.id == done.last?.id)
}

/// The demo's waiting proposal, read through the session as the app reads it, with the audit
/// entry that filed it found and the agent's claim kept apart.
@Test func theSessionReadsTheBoardFromTheService() async throws {
  let session = ControlSession { _ in appClient() }
  let board = try await session.proposalBoard().get()
  let card = try #require(board.pending.first)
  #expect(card.id == PolicyState.demo.proposals[0].id)
  #expect(card.verified.first { $0.label == "Kind" }?.value == "MCP server (an AI agent)")
  #expect(card.claimed.map(\.value) == ["Example Agent", "1.0"])
  #expect(card.summary == "1 change: add a rule")
}

/// Rejecting is one call, and needs nothing but the click: it leaves the policy as it was.
@Test func rejectingClosesTheProposalAndChangesNothing() async throws {
  let session = ControlSession { _ in appClient() }
  let id = PolicyState.demo.proposals[0].id
  let rulesBefore = try await session.call { try await $0.rules() }.get()
  let outcome = await session.reject(proposal: id)
  #expect(outcome.succeeded)
  #expect(outcome.message == "Rejected. Nothing was changed.")
  #expect(
    try await session.call { try await $0.proposal(id: id) }.get().status == .known(.rejected))
  #expect(try await session.call { try await $0.rules() }.get() == rulesBefore)

  let again = await session.reject(proposal: id)
  #expect(!again.succeeded)
  #expect(again.message == "Not rejected. It is rejected already.")
}
