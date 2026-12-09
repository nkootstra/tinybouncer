import ControlAPI
import Foundation
import TinyBouncerCore
import TinyBouncerService

extension PolicyState {
  /// What `tinybouncer-demo` serves: fictional apps, reserved example domains and documentation
  /// address ranges, with fixed ids and dates so output is reproducible. The product version says
  /// `fake` so nobody mistakes it for a real installation. One proposal from a fictional agent waits
  /// for a person.
  public static let demo = PolicyState(
    rules: [
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000001")!,
        definition: RuleDefinition(
          process: .codeID(CodeID("EXAMPLE123/com.example.browser")!), owner: .me, remote: .any,
          ports: .only([PortRange(80), PortRange(443)]), protocol: .tcp, direction: .outgoing,
          action: .allow, priority: .normal),
        lifetime: .forever, enabled: true, origin: .user, notes: "Web browsing",
        createdBy: "demo", createdAt: Date(timeIntervalSince1970: 1_767_225_600)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000002")!,
        definition: RuleDefinition(
          process: .any, owner: .anyone, remote: .domain("tracking.example.net"), ports: .any,
          protocol: .any, direction: .both, action: .deny, priority: .high),
        lifetime: .forever, enabled: true, origin: .blocklist, createdBy: "demo",
        createdAt: Date(timeIntervalSince1970: 1_767_229_200)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000003")!,
        definition: RuleDefinition(
          process: .codeID(CodeID("EXAMPLE123/com.example.app")!), owner: .me,
          remote: .ip(IPRange("192.0.2.0/24")!), ports: .only([PortRange(8443)]), protocol: .tcp,
          direction: .outgoing, action: .allow, priority: .normal),
        lifetime: .forever, profile: "Work", enabled: true, origin: .alert, createdBy: "demo",
        createdAt: Date(timeIntervalSince1970: 1_767_232_800)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000004")!,
        definition: RuleDefinition(
          process: .path("/usr/local/bin/example-sync"), owner: .me,
          remote: .host("api.example.org"), ports: .only([PortRange(443)]), protocol: .tcp,
          direction: .outgoing, action: .allow, priority: .normal),
        lifetime: .forever, enabled: true, origin: .agent, notes: "Suggested by an agent",
        createdBy: "example-agent", createdAt: Date(timeIntervalSince1970: 1_767_236_400)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000005")!,
        definition: RuleDefinition(
          process: .any, owner: .system, remote: .ip(IPRange("2001:db8::/32")!), ports: .any,
          protocol: .udp, direction: .incoming, action: .deny, priority: .normal),
        lifetime: .forever, enabled: false, origin: .import, createdBy: "demo",
        createdAt: Date(timeIntervalSince1970: 1_767_240_000)),
    ],
    proposals: [
      // Waits until 2099, so the demo never shows it expired.
      ProposalRecord(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000101")!,
        changes: [
          .addRule(
            NewRule(
              definition: RuleDefinition(
                process: .path("/usr/local/bin/example-backup"), owner: .me,
                remote: .host("backup.example.org"), ports: .only([PortRange(443)]),
                protocol: .tcp, direction: .outgoing, action: .allow, priority: .normal),
              notes: "Nightly backup"))
        ],
        rationale:
          "Fictional demo proposal: the example backup tool uploads to backup.example.org.",
        requester: Caller(
          role: .agent,
          identity: CallerIdentity(
            kind: .mcp, name: "example-agent",
            session: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000201")!)),
        createdAt: Date(timeIntervalSince1970: 1_767_243_600),
        expiresAt: Date(timeIntervalSince1970: 4_070_908_800))
    ],
    filter: .running, mode: .alert, activeProfile: "Work", extensionHealth: .healthy,
    productVersion: "0.0.0-fake")

  /// The audit log `tinybouncer-demo` starts with, oldest first, as the write gate would have
  /// recorded it: the fictional agent proposing the rule it suggested, a person approving that
  /// proposal, and the agent filing the proposal that still waits. Every name, session and client
  /// is fictional.
  public static let demoAudit: [AuditEntry] = {
    let suggested = demo.rules[3]
    let approvedProposal = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000102")!
    let agent = AuditActor(
      identity: CallerIdentity(
        kind: .mcp, name: "example-agent",
        session: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000201")!),
      role: .agent, claimedClient: ClaimedClient(name: "Example Agent", version: "1.0"))
    let person = AuditActor(
      identity: CallerIdentity(
        kind: .cli, name: "cli", session: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000202")!),
      role: .editor)
    return [
      AuditEntry(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000401")!,
        at: suggested.createdAt.addingTimeInterval(-600), actor: agent, action: .addRule,
        result: .proposed, proposalID: approvedProposal),
      AuditEntry(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000402")!,
        at: suggested.createdAt, actor: person, action: .approveProposal, result: .applied,
        ruleID: suggested.id, proposalID: approvedProposal, after: suggested),
      AuditEntry(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000403")!,
        at: demo.proposals[0].createdAt, actor: agent, action: .addRule, result: .proposed,
        proposalID: demo.proposals[0].id),
    ]
  }()
}
