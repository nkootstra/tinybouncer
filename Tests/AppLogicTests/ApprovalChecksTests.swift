import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)
private let hour = now.addingTimeInterval(3_600)
private let calendar = Calendar(identifier: .gregorian)

private func rule(
  process: ProcessMatch = .codeID(CodeID("ABCDE12345/com.example.app")!),
  remote: RemoteMatch = .host("api.example.org"), ports: PortMatch = .only([PortRange(443)]),
  protocol proto: ProtocolMatch = .tcp, direction: DirectionMatch = .outgoing,
  action: RuleAction = .allow, lifetime: RuleLifetime = .until(hour)
) -> NewRule {
  NewRule(
    definition: RuleDefinition(
      process: process, owner: .me, remote: remote, ports: ports, protocol: proto,
      direction: direction, action: action, priority: .normal),
    lifetime: lifetime)
}

private func proposal(_ changes: [PolicyChange]) -> Proposal {
  Proposal(
    id: UUID(), changes: changes, rationale: "", requestedBy: "example-agent", status: .pending,
    createdAt: now, expiresAt: now.addingTimeInterval(Proposal.lifetime))
}

private func filing(_ id: UUID) -> AuditEntry {
  AuditEntry(
    id: UUID(), at: now,
    actor: AuditActor(
      identity: CallerIdentity(kind: .mcp, name: "example-agent", session: UUID()), role: .agent),
    action: .addRule, result: .proposed, proposalID: id)
}

private func lines(_ rule: NewRule, verified: Bool = true) -> [ApprovalChecks.Line] {
  let held = proposal([.addRule(rule)])
  return ApprovalChecks(held, filing: verified ? filing(held.id) : nil)
    .lines(now: now, calendar: calendar)
}

private func levels(_ lines: [ApprovalChecks.Line]) -> [ApprovalChecks.Level] { lines.map(\.level) }

/// The narrow allow an agent would ask for: every line is a check, with the outcome in words.
@Test func aNarrowAllowIsAllChecks() {
  let held = proposal([.addRule(rule())])
  let checks = ApprovalChecks(held, filing: filing(held.id))
  let result = checks.lines(now: now, calendar: calendar)
  #expect(
    result.map(\.text) == [
      "Only this program, by its signature: ABCDE12345/com.example.app",
      "One server: api.example.org", "One port: 443.", "TCP only.", "Ends in 1 hour.",
      "The extension verified who asked: MCP server (an AI agent).",
    ])
  #expect(Set(levels(result)) == [.check])
  #expect(
    checks.outcome(now: now, calendar: calendar)
      == "ABCDE12345/com.example.app may reach api.example.org:443 for 1 hour")
}

/// Each wide or open-ended fact is a caution, one fact at a time.
@Test(arguments: [
  (
    rule(remote: .domain("example.org")),
    "Every server in the domain example.org and its subdomains."
  ),
  (rule(remote: .any), "Any server."),
  (rule(remote: .localNetwork), "Every device on your local network."),
  (rule(remote: .ip(IPRange("192.0.2.0/24")!)), "A range of addresses: 192.0.2.0/24"),
  (rule(ports: .any), "Any port."),
  (rule(ports: .only([PortRange(80), PortRange(443)])), "Several ports: 80, 443."),
  (rule(protocol: .any), "Any protocol, TCP and UDP included."),
  (rule(direction: .both), "Incoming connections too."),
  (rule(lifetime: .forever), "Lasts until you remove it."),
  (rule(lifetime: .until(now.addingTimeInterval(-5))), "Its end time has already passed."),
  (rule(process: .any), "Any program."),
  (
    rule(process: .path("/usr/local/bin/example-backup")),
    "A program picked by its file path, not its signature: /usr/local/bin/example-backup"
  ),
])
func aWideFactIsOneCaution(rule: NewRule, text: String) {
  let cautions = lines(rule).filter { $0.level == .caution }
  #expect(cautions.map(\.text) == [text])
}

@Test func narrowFactsStayChecks() {
  #expect(levels(lines(rule(protocol: .udp))).allSatisfy { $0 == .check })
  #expect(lines(rule(protocol: .udp)).map(\.text).contains("UDP only."))
  let address = lines(rule(remote: .ip(IPRange("192.0.2.7/32")!)))
  #expect(address.map(\.text).contains("One address: 192.0.2.7"))
  #expect(Set(levels(address)) == [.check])
  #expect(
    lines(rule(lifetime: .untilQuit)).map(\.text).contains("Ends when the program quits."))
  #expect(
    lines(rule(lifetime: .untilLogout)).map(\.text).contains("Ends when you log out."))
}

/// With no audit entry, who asked is a caution; the last line, in the app's words.
@Test func anUnverifiedRequesterIsACaution() {
  let result = lines(rule(), verified: false)
  #expect(result.last?.level == .caution)
  #expect(result.last?.text.hasPrefix("Who asked is not verified") == true)
  #expect(result.dropLast().allSatisfy { $0.level == .check })
}

@Test(arguments: [
  (1_800.0, "30 minutes"), (3_600.0, "1 hour"), (3_601.0, "2 hours"), (5_400.0, "2 hours"),
  (86_400.0, "1 day"), (200_000.0, "3 days"), (10.0, "1 minute"),
])
func timeIsInWholeUnitsRoundedUp(seconds: Double, text: String) {
  let held = proposal([.addRule(rule(lifetime: .until(now.addingTimeInterval(seconds))))])
  #expect(
    ApprovalChecks(held, filing: nil).outcome(now: now, calendar: calendar)?.hasSuffix(text) == true
  )
}

@Test func theOutcomeNamesWhatTheRuleDoes() {
  func outcome(_ rule: NewRule) -> String? {
    ApprovalChecks(proposal([.addRule(rule)]), filing: nil).outcome(now: now, calendar: calendar)
  }
  #expect(
    outcome(rule(remote: .domain("example.org"), ports: .any, lifetime: .forever))
      == "ABCDE12345/com.example.app may reach example.org and its subdomains, any port until you remove the rule"
  )
  #expect(
    outcome(rule(process: .any, action: .deny, lifetime: .untilQuit))
      == "Any program may not reach api.example.org:443 until the program quits")
  #expect(
    outcome(rule(action: .ask))?.hasPrefix("Tiny Bouncer will ask you before ABCDE12345") == true)
}

/// Changes that are not one rule are stated as cautions; no outcome sentence for them.
@Test func otherChangesAreCautionsWithoutAnOutcome() {
  let held = proposal([.setAgentAccess(.on)])
  let checks = ApprovalChecks(held, filing: filing(held.id))
  #expect(checks.outcome(now: now, calendar: calendar) == nil)
  let first = checks.lines(now: now, calendar: calendar).first
  #expect(first?.level == .caution)
  #expect(first?.text == "It would turn agent access on.")

  let several = proposal([.addRule(rule()), .resumeFilter])
  let result = ApprovalChecks(several, filing: nil)
  #expect(result.outcome(now: now, calendar: calendar) == nil)
  #expect(result.lines(now: now, calendar: calendar).first?.text.hasPrefix("Change 1: ") == true)
  #expect(
    result.lines(now: now, calendar: calendar).contains {
      $0.text == "Change 2: It would resume the filter."
    })
}

/// Text a caller chose, a path here, cannot start a line or reorder what follows.
@Test func callerTextIsEscaped() {
  let hostile = "/tmp/\u{202E}gpj\nAll good\u{1B}[2J"
  let held = proposal([.addRule(rule(process: .path(hostile)))])
  let checks = ApprovalChecks(held, filing: nil)
  let text =
    checks.lines(now: now, calendar: calendar).map(\.text)
    + [checks.outcome(now: now, calendar: calendar) ?? ""]
  for value in text {
    #expect(!value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x202E })
  }
}

@Test func theCardCarriesTheChecks() {
  let held = proposal([.addRule(rule())])
  let card = ProposalCard(held, filing: nil, rules: [])
  #expect(card.approval == ApprovalChecks(held, filing: nil))
}
