import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

/// Which roles may make each call. Written out cell by cell so that a change to a call's minimum
/// role, or to the role order, shows up here as a deliberate edit.
private let permitted: [ControlCall: Set<CallerRole>] = [
  .getStatus: [.reader, .agent, .operator, .editor, .admin],
  .getVersion: [.reader, .agent, .operator, .editor, .admin],
  .getCapabilities: [.reader, .agent, .operator, .editor, .admin],
  .listRules: [.reader, .agent, .operator, .editor, .admin],
  .getRule: [.reader, .agent, .operator, .editor, .admin],
  .addRule: [.agent, .operator, .editor, .admin],
  .removeRule: [.agent, .operator, .editor, .admin],
  .updateRule: [.agent, .operator, .editor, .admin],
  .listProposals: [.reader, .agent, .operator, .editor, .admin],
  .getProposal: [.reader, .agent, .operator, .editor, .admin],
  .approveProposal: [.editor, .admin],
  .rejectProposal: [.editor, .admin],
  .listAudit: [.reader, .agent, .operator, .editor, .admin],
  .setMode: [.agent, .operator, .editor, .admin],
  .pauseFilter: [.agent, .operator, .editor, .admin],
  .resumeFilter: [.agent, .operator, .editor, .admin],
  .explainVerdict: [.reader, .agent, .operator, .editor, .admin],
  .exportRules: [.reader, .agent, .operator, .editor, .admin],
  .importRules: [.agent, .operator, .editor, .admin],
  .setAgentAccess: [.agent, .operator, .editor, .admin],
  .setAgentNarrowAllow: [.agent, .operator, .editor, .admin],
  // A terminal alone never proves a person, so the CLI's `operator` cannot answer alerts.
  .listAlerts: [.admin],
  .answerAlert: [.admin],
]

/// One request for each call. The switch has no default, so a new call does not compile until it
/// has a sample here and a row in `permitted`. The schema test encodes these too.
func sampleRequest(for call: ControlCall) -> ControlRequest {
  switch call {
  case .getStatus: .getStatus
  case .getVersion: .getVersion
  case .getCapabilities: .getCapabilities
  case .listRules: .listRules(RuleQuery())
  case .getRule: .getRule(id: UUID())
  case .addRule:
    .addRule(
      NewRule(
        definition: RuleDefinition(
          process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
          remote: .domain("example.com"), ports: .only([PortRange(443)]), protocol: .tcp,
          direction: .outgoing, action: .allow, priority: .normal),
        lifetime: .until(Date(timeIntervalSince1970: 1_790_000_000)), enabled: false,
        notes: "Sample"),
      rationale: "Needed for the sample", dryRun: true)
  case .removeRule:
    .removeRule(id: UUID(), ifRevision: 3, rationale: "No longer needed", dryRun: true)
  case .updateRule:
    .updateRule(
      id: UUID(), ifRevision: 3,
      set: RuleUpdate(
        definition: RuleDefinition(
          process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
          remote: .domain("example.com"), ports: .only([PortRange(443)]), protocol: .tcp,
          direction: .outgoing, action: .deny, priority: .normal),
        lifetime: .until(Date(timeIntervalSince1970: 1_790_000_000)), enabled: true,
        notes: "Sample"),
      rationale: "Needed for the sample", dryRun: true)
  case .listProposals: .listProposals(ProposalQuery())
  case .getProposal: .getProposal(id: UUID())
  case .approveProposal: .approveProposal(id: UUID())
  case .rejectProposal: .rejectProposal(id: UUID())
  case .listAudit:
    .listAudit(
      AuditQuery(since: Date(timeIntervalSince1970: 1_790_000_000), actor: "person", limit: 10))
  case .setMode: .setMode(.silentDeny, rationale: "Lock it down", dryRun: true)
  case .pauseFilter: .pauseFilter(minutes: 30, rationale: "Installing an update", dryRun: true)
  case .resumeFilter: .resumeFilter(rationale: "Update done", dryRun: true)
  case .explainVerdict:
    .explainVerdict(
      connection: DescribedConnection(
        codeID: CodeID("ABCDE12345/com.example.app")!,
        path: "/Applications/Example.app/Contents/MacOS/Example",
        hostname: "api.example.com", address: InternetAddress("192.0.2.7"), port: 443,
        protocol: .udp, direction: .incoming, owner: .system))
  case .exportRules: .exportRules
  case .importRules:
    .importRules(
      RulesFile(rules: [
        RulesFile.Entry(
          definition: RuleDefinition(
            process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
            remote: .domain("example.com"), ports: .only([PortRange(443)]), protocol: .tcp,
            direction: .outgoing, action: .deny, priority: .normal),
          notes: "Sample", enabled: false,
          lifetime: .until(Date(timeIntervalSince1970: 1_790_000_000)))
      ]), rationale: "Shared by a colleague", dryRun: true)
  case .setAgentAccess: .setAgentAccess(.off, rationale: "Going away for the weekend", dryRun: true)
  case .setAgentNarrowAllow:
    .setAgentNarrowAllow(.off, rationale: "Back to asking me first", dryRun: true)
  case .listAlerts: .listAlerts
  case .answerAlert:
    .answerAlert(
      id: UUID(),
      answer: AlertChoice(
        verdict: .allow, server: .wholeDomain, port: .anyPort, duration: .hours(2)),
      presenceChecked: true)
  }
}

@Test func everyCallHasADecidedMinimumRole() {
  #expect(Set(permitted.keys) == Set(ControlCall.allCases))
}

@Test(arguments: ControlCall.allCases, CallerRole.allCases)
func requestIsPermittedExactlyForItsRoles(call: ControlCall, role: CallerRole) {
  let request = sampleRequest(for: call)
  #expect(request.call == call)
  #expect(request.isPermitted(role: role) == permitted[call, default: []].contains(role))
}

@Test func rolesAreOrderedFromLeastToMostPowerful() {
  let order: [CallerRole] = [.reader, .agent, .operator, .editor, .admin]
  #expect(CallerRole.allCases.sorted() == order)
  for (lower, higher) in zip(order, order.dropFirst()) {
    #expect(lower < higher)
    #expect(!(higher < lower))
  }
}
