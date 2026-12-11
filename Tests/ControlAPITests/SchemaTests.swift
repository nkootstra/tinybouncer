import ControlAPI
import ControlAPISchema
import Foundation
import SchemaValidation
import Testing
import TinyBouncerCore

private let createdAt = Date(timeIntervalSince1970: 1_790_000_000)

private func rule(
  process: ProcessMatch = .any,
  via: ProcessMatch? = nil,
  remote: RemoteMatch = .any,
  ports: PortMatch = .any,
  lifetime: RuleLifetime = .forever,
  profile: String? = nil
) -> Rule {
  Rule(
    id: UUID(),
    definition: RuleDefinition(
      process: process, via: via, owner: .me, remote: remote, ports: ports, protocol: .tcp,
      direction: .outgoing, action: .deny, priority: .high),
    lifetime: lifetime, profile: profile, enabled: true, origin: .agent,
    notes: "Sample", createdBy: "test", createdAt: createdAt)
}

/// Rules that between them use every form of every rule criterion.
private let sampleRules: [Rule] = [
  rule(),
  rule(
    process: .codeID(CodeID("ABCDE12345/com.example.browser")!), via: .path("/usr/libexec/helper")),
  rule(process: .path("/usr/bin/curl"), remote: .localNetwork),
  rule(remote: .host("api.example.com"), ports: .only([PortRange(443)]), lifetime: .untilQuit),
  rule(remote: .domain("example.com"), lifetime: .untilLogout, profile: "Work"),
  rule(remote: .ip(IPRange("192.0.2.0/24")!), lifetime: .until(createdAt)),
]

private let sampleStatuses: [FirewallStatus] = [
  FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "0.1.0"),
  FirewallStatus(
    filter: .paused(until: createdAt), mode: .silentAllow, activeProfile: "Work",
    extensionHealth: .needsUserApproval, productVersion: "0.1.0"),
  FirewallStatus(
    filter: .off, mode: .silentDeny, extensionHealth: .degraded, productVersion: "0.1.0"),
  FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: .degraded, storeIssue: .newer,
    agentAccess: .off, agentNarrowAllow: .on, productVersion: "0.1.0"),
  FirewallStatus(
    filter: .running, mode: .silentDeny, extensionHealth: .healthy,
    auditIssue: .unreadableEntries, productVersion: "0.1.0"),
  {
    // As a client reads a newer service's status.
    var status = FirewallStatus(
      filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "9.0.0")
    status.filter = .unknown(.object(["drainingUntil": .string("2027-01-01T00:00:00Z")]))
    status.mode = .unknown(.string("lockdown"))
    status.extensionHealth = .unknown(.string("updating"))
    status.storeIssue = .unknown(.string("locked"))
    status.agentAccess = .unknown(.string("readOnly"))
    status.agentNarrowAllow = .unknown(.string("sometimes"))
    status.auditIssue = .unknown(.string("truncated"))
    return status
  }(),
]

private let sampleChange = PolicyChange.addRule(
  NewRule(
    definition: sampleRules[1].definition, lifetime: .until(createdAt), enabled: false,
    notes: "Sample"))

/// A proposal a person has resolved, so every field is there.
let sampleProposal = Proposal(
  id: UUID(),
  changes: [
    sampleChange, .addRule(NewRule(definition: sampleRules[0].definition)),
    .removeRule(id: sampleRules[2].id, ifRevision: 2),
    .updateRule(id: sampleRules[3].id, ifRevision: 1, set: RuleUpdate(enabled: false)),
    .updateRule(
      id: sampleRules[4].id, ifRevision: 5,
      set: RuleUpdate(
        definition: sampleRules[1].definition, lifetime: .forever, enabled: true,
        notes: "Every key")),
    .setMode(.silentAllow),
    .pauseFilter(minutes: 30),
    .resumeFilter,
    .setAgentAccess(.on),
    .setAgentNarrowAllow(.on),
  ],
  rationale: "Needed for the sample", requestedBy: "example-agent", status: .approved,
  createdAt: createdAt, expiresAt: createdAt + 86_400, resolvedBy: "person",
  resolvedAt: createdAt + 60)

/// As a client reads a newer service's proposal: a status and a change it does not know.
let newerProposal: Proposal = {
  var proposal = sampleProposal
  proposal.status = .unknown(.string("withdrawn"))
  proposal.changes.append(
    .unknown(.object(["kind": .string("setProfile"), "profile": .string("Work")])))
  proposal.changes.append(.unknown(.object(["kind": .string("setMode"), "mode": .string("off")])))
  proposal.resolvedBy = nil
  proposal.resolvedAt = nil
  return proposal
}()

let sampleOutcomes: [ChangeOutcome] = [
  .applied(sampleRules[1], auditID: UUID()), .proposed(sampleProposal, auditID: UUID()),
  .applied(sampleRules[2]), .applied(mode: .silentDeny, auditID: UUID()),
  .applied(filter: .paused(until: createdAt + 1_800), auditID: UUID()),
  .applied(filter: .running, auditID: UUID()),
  .applied(agentAccess: .off, auditID: UUID()),
  .applied(agentNarrowAllow: .on, auditID: UUID()),
  ChangeOutcome(
    status: .known(.applied), filter: .unknown(.object(["state": .string("stopping")]))),
  .wouldApply(.tightening),
  .wouldPropose(.widening),
  ChangeOutcome(
    status: .unknown(.string("queued")), effect: .unknown(.string("neutral")),
    proposal: newerProposal),
]

/// An alert with every field filled, and one a newer service sends with values this version does
/// not know.
let sampleAlerts: [ConnectionAlert] = [
  ConnectionAlert(
    id: UUID(), kind: .summary, status: .missed, openedAt: createdAt,
    codeID: CodeID("ABCDE12345/com.example.app"), path: "/Applications/Example.app/Example",
    hostname: "api.example.com", address: InternetAddress("192.0.2.7"), port: 443,
    protocol: .udp, direction: .incoming, owner: .system, places: 4, waiting: 2,
    missedFlows: 3, issues: ["unsigned", "changed"]),
  ConnectionAlert(id: UUID(), openedAt: createdAt, path: "/tmp/tool", port: nil, protocol: .icmp),
  {
    var alert = ConnectionAlert(
      id: UUID(), openedAt: createdAt, hostname: "a.example.org", port: 80)
    alert.kind = .unknown(.string("digest"))
    alert.status = .unknown(.string("snoozed"))
    return alert
  }(),
]

let sampleResults: [Result<ControlResponse, ControlError>] =
  sampleStatuses.map { .success(.status($0)) } + sampleOutcomes.map { .success(.change($0)) } + [
    .success(.version(ServiceVersion(productVersion: "0.1.0"))),
    .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases)))),
    .success(.rules(sampleRules)),
    .success(.rule(sampleRules[1])),
    .success(.proposals([sampleProposal, newerProposal])),
    .success(.proposal(sampleProposal)),
    .success(
      .resolution(ProposalResolution(proposal: sampleProposal, rules: sampleRules, auditID: UUID()))
    ),
    .success(.audit(sampleAuditEntries)),
    .success(.audit(sampleAuditEntries, page: AuditPage(nextBefore: UUID(), unreadable: 2))),
    .success(.audit([])),
    .success(.resolution(ProposalResolution(proposal: newerProposal, rules: []))),
    .success(.explanation(sampleExplanation)),
    .success(.explanation(newerExplanation)),
    .success(.alerts(sampleAlerts)),
    .success(.alerts([])),
    .success(.answered(AlertOutcome(alertID: UUID(), verdict: .allow, auditID: UUID()))),
    .success(
      .answered(
        AlertOutcome(
          alertID: UUID(), verdict: .deny, rule: sampleRules[1], outrankedBy: UUID(),
          auditID: UUID()))),
    .success(.export(RulesExport(exporting: sampleRules))),
    .success(.export(RulesExport(file: RulesFile(rules: [])))),
    .success(.imported(.applied([sampleRules[1], sampleRules[2]], skipped: 1, auditID: UUID()))),
    .success(.imported(.proposed(sampleProposal, skipped: 0, auditID: UUID()))),
    .success(.imported(.wouldApply(.tightening, added: 2, skipped: 0))),
    .success(.imported(.wouldPropose(.widening, added: 1, skipped: 4))),
    .success(
      .imported(
        ImportOutcome(
          status: .unknown(.string("queued")), effect: .unknown(.string("neutral")), added: 1,
          skipped: 0))),
    .failure(.notPermitted(requiredRole: .known(.admin))),
    .failure(.notPermitted(requiredRole: .unknown(.string("auditor")))),
    .failure(.notFound),
    .failure(.alreadyExists(ruleID: UUID())),
    .failure(.revisionConflict(current: 4)),
    .failure(.tooManyProposals),
    .failure(.notPending(status: .known(.approved))),
    .failure(.notPending(status: .unknown(.string("withdrawn")))),
    .failure(.invalidRequest(reason: "Unknown field")),
    .failure(.unavailable),
    .failure(.storeUnavailable),
    .failure(.agentAccessOff),
    .failure(.rateLimited(retryAt: Date(timeIntervalSince1970: 1_790_000_061), retryAfter: 51)),
    .failure(.unsupportedVersion(requested: 2, supported: [1])),
    .failure(.unsupportedCall(call: "listConnections")),
    .failure(.unrecognized(code: "quotaExceeded")),
  ]

/// An explanation with every field filled: a rule decided, others lost or sat out, and the
/// service runs degraded.
private let sampleExplanation = VerdictExplanation(
  verdict: .known(.deny), decidedBy: .known(.rule),
  rule: ExplainedRule(id: sampleRules[0].id, revision: 2, action: .deny), mode: .known(.alert),
  filter: .known(.running),
  outranked: [
    ExplainedRule(id: sampleRules[1].id, revision: 1, action: .allow, lostOn: .known(.priority))
  ],
  inactive: [
    ExplainedRule(
      id: sampleRules[2].id, revision: 1, action: .allow, inactiveBecause: .known(.disabled))
  ],
  storeIssue: .known(.unreadable))

/// An explanation as a client reads a newer service's: values it does not know everywhere one
/// may be kept.
private let newerExplanation = VerdictExplanation(
  verdict: .unknown(.string("allowOnce")), decidedBy: .unknown(.string("blocklist")),
  mode: .unknown(.string("learning")), filter: .unknown(.object(["state": .string("stopping")])),
  outranked: [
    ExplainedRule(
      id: sampleRules[1].id, revision: 1, action: .allow, lostOn: .unknown(.string("age")))
  ],
  inactive: [
    ExplainedRule(
      id: sampleRules[2].id, revision: 1, action: .allow,
      inactiveBecause: .unknown(.string("snoozed")))
  ],
  storeIssue: .unknown(.string("locked")))

/// A caller with everything the host can verify and observe, and what it claimed.
let sampleActor = AuditActor(
  identity: CallerIdentity(
    kind: .mcp, name: "mcp", session: UUID(), user: CallerIdentity.User(id: 501, name: "person"),
    code: CallerIdentity.Code(
      codeID: "EXAMPLE123/com.example.agent-server", signingID: "com.example.agent-server",
      teamID: "EXAMPLE123", cdhash: "0123456789abcdef0123456789abcdef01234567"),
    observed: CallerIdentity.Observed(
      path: "/usr/local/bin/example-agent-server", pid: 4242,
      launchedBy: [
        CallerIdentity.Executable(
          codeID: "EXAMPLE123/com.example.agent",
          path: "/Applications/Example Agent.app/Contents/MacOS/Example Agent")
      ],
      terminal: false)),
  role: .agent, claimedClient: ClaimedClient(name: "Example Agent", version: "1.0"))

/// A caller the host knows only by kind, name and session.
private func plainActor(_ name: String, role: CallerRole) -> AuditActor {
  AuditActor(identity: CallerIdentity(kind: .cli, name: name, session: UUID()), role: role)
}

/// Audit entries that between them fill every field: a change by a person with the rule before
/// and after, a change by a caller with everything verified, observed and claimed, the service's
/// own expiry without a role, a rejection, and, as a client reads a newer service's entry, a
/// role, kind, action and result it does not know.
let sampleAuditEntries: [AuditEntry] = [
  AuditEntry(
    id: UUID(), at: createdAt, actor: plainActor("person", role: .editor),
    action: .approveProposal, result: .applied, ruleID: sampleRules[1].id,
    proposalID: sampleProposal.id, before: sampleRules[1], after: sampleRules[2]),
  AuditEntry(
    id: UUID(), at: createdAt, actor: sampleActor, action: .addRule, result: .applied,
    ruleID: sampleRules[1].id, after: sampleRules[1]),
  AuditEntry(
    id: UUID(), at: createdAt, actor: .service(session: UUID()), action: .expireProposal,
    result: .expired, proposalID: sampleProposal.id),
  AuditEntry(
    id: UUID(), at: createdAt, actor: sampleActor, action: .setMode, result: .applied,
    beforeMode: .alert, afterMode: .silentDeny),
  AuditEntry(
    id: UUID(), at: createdAt, actor: sampleActor, action: .pauseFilter, result: .applied,
    beforeFilter: .running, afterFilter: .paused(until: createdAt + 1_800)),
  AuditEntry(
    id: UUID(), at: createdAt, actor: .service(session: UUID()), action: .expirePause,
    result: .expired, beforeFilter: .paused(until: createdAt), afterFilter: .running),
  AuditEntry(
    id: UUID(), at: createdAt, actor: plainActor("person", role: .editor),
    action: .resumeFilter, result: .applied, beforeFilter: .paused(until: createdAt + 60),
    afterFilter: .off),
  AuditEntry(
    id: UUID(), at: createdAt, actor: plainActor("person", role: .editor),
    action: .rejectProposal, result: .rejected, proposalID: sampleProposal.id),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: sampleActor, action: .setAgentAccess, result: .applied)
    entry.beforeAgentAccess = .known(.on)
    entry.afterAgentAccess = .known(.off)
    return entry
  }(),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: sampleActor, action: .setAgentNarrowAllow,
      result: .applied)
    entry.beforeAgentNarrowAllow = .known(.off)
    entry.afterAgentNarrowAllow = .known(.on)
    return entry
  }(),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: sampleActor, action: .addRule, result: .applied,
      ruleID: sampleRules[0].id, after: sampleRules[0])
    entry.reason = .known(.narrowAgentAllow)
    return entry
  }(),
  AuditEntry(
    id: UUID(), at: createdAt, actor: sampleActor, action: .addRule, result: .rateLimited),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: sampleActor, action: .importRules, result: .proposed,
      proposalID: sampleProposal.id)
    entry.added = 3
    entry.skipped = 1
    return entry
  }(),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: plainActor("person", role: .admin), action: .answerAlert,
      result: .applied, ruleID: sampleRules[1].id, after: sampleRules[1])
    entry.answered = AnsweredAlert(
      alert: sampleAlerts[0],
      choice: AlertChoice(verdict: .allow, server: .thisHost, port: .thisPort, duration: .always),
      presenceChecked: true)
    return entry
  }(),
  {
    var entry = AuditEntry(
      id: UUID(), at: createdAt, actor: plainActor("example-agent", role: .agent),
      action: .addRule, result: .refused)
    entry.actor.role = .unknown(.string("auditor"))
    entry.actor.identity.kind = .unknown(.string("daemon"))
    entry.action = .unknown(.string("exportAudit"))
    entry.result = .unknown(.string("deferred"))
    entry.reason = .unknown(.string("newPath"))
    entry.beforeAgentNarrowAllow = .unknown(.string("sometimes"))
    entry.afterAgentNarrowAllow = .unknown(.string("sometimes"))
    return entry
  }(),
]

let sampleRequests: [ControlRequest] =
  ControlCall.allCases.map(sampleRequest(for:)) + [
    .listRules(RuleQuery(action: .allow, origin: .user, enabled: false)),
    .listProposals(ProposalQuery(status: .pending)),
    .listAudit(AuditQuery()),
    .listAudit(
      AuditQuery(since: createdAt, actor: "mcp", session: UUID(), limit: 10, before: UUID())),
  ]

/// Every sample request in an envelope, and one envelope that says what its client is.
let sampleRequestEnvelopes: [RequestEnvelope] =
  sampleRequests.map { RequestEnvelope($0) } + [
    RequestEnvelope(.getStatus, client: ClaimedClient(name: "Example Agent", version: "1.0"))
  ]

/// Every sample as it goes over the wire, encoded by the real Codable implementations.
private func sampleEnvelopes() throws -> [Data] {
  let encoder = JSONEncoder()
  return try sampleRequestEnvelopes.map { try encoder.encode($0) }
    + sampleResults.map { try encoder.encode(ResponseEnvelope($0)) }
}

/// Guards the hand-written schema against drifting from the Codable types: every sample must
/// validate, and between them the samples must take every `oneOf` and `anyOf` branch and fill every declared
/// property, so a variant or field cannot be added to or left on one side only unnoticed.
@Test func everyEncodedVariantMatchesTheSchema() throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  var taken: Set<String> = []
  for envelope in try sampleEnvelopes() {
    do {
      taken.formUnion(try validator.validate(JSON(envelope)).taken)
    } catch {
      Issue.record("\(error) in \(String(decoding: envelope, as: UTF8.self))")
    }
  }
  #expect(validator.alternatives.subtracting(taken).sorted() == [])
}

/// The MCP server's `get_status` output schema is cut from the same definitions, so it cannot
/// drift from the Control API's.
@Test func everyStatusMatchesTheStatusSchema() throws {
  let validator = try SchemaValidator(schema: JSON(statusSchema()))
  var taken: Set<String> = []
  for status in sampleStatuses {
    taken.formUnion(try validator.validate(JSON(JSONEncoder().encode(status))).taken)
  }
  #expect(validator.alternatives.subtracting(taken).sorted() == [])
}

/// The schema states the caps the service enforces on text a writer sends, counted in Unicode
/// scalars as the service counts them.
@Test(arguments: [
  (ControlCall.addRule, ["notes"], NewRule.maximumNotesLength),
  (.addRule, ["rationale"], Proposal.maximumRationaleLength),
  (.removeRule, ["rationale"], Proposal.maximumRationaleLength),
  (.updateRule, ["set", "notes"], NewRule.maximumNotesLength),
  (.updateRule, ["rationale"], Proposal.maximumRationaleLength),
  (.setMode, ["rationale"], Proposal.maximumRationaleLength),
  (.pauseFilter, ["rationale"], Proposal.maximumRationaleLength),
  (.resumeFilter, ["rationale"], Proposal.maximumRationaleLength),
  (.setAgentAccess, ["rationale"], Proposal.maximumRationaleLength),
  (.setAgentNarrowAllow, ["rationale"], Proposal.maximumRationaleLength),
  (.explainVerdict, ["connection", "hostname"], DescribedConnection.maximumHostnameLength),
  (.explainVerdict, ["connection", "path"], DescribedConnection.maximumProcessLength),
])
func schemaCapsWhatTheServiceCaps(call: ControlCall, field: [String], maximum: Int) throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  let request = try JSON(JSONEncoder().encode(RequestEnvelope(sampleRequest(for: call))))
  func setting(_ text: String, at path: ArraySlice<String>, in value: JSON) -> JSON {
    guard let key = path.first, case .object(var members) = value else { return .string(text) }
    members[key] = setting(text, at: path.dropFirst(), in: members[key] ?? .object([:]))
    return .object(members)
  }
  func with(_ text: String) -> JSON {
    setting(text, at: (["request"] + field)[...], in: request)
  }
  // An "é" written as e and a combining accent is one character and two scalars.
  let atCap = String(repeating: "e\u{301}", count: maximum / 2)
  #expect(throws: Never.self) { try validator.validate(with(atCap)) }
  #expect(throws: SchemaViolation.self) { try validator.validate(with(atCap + "x")) }
}

/// The schema's code ID pattern and `CodeID` accept the same strings, in the requests that carry
/// one and in a rules file: a rule a client could write that the service refuses, or the other
/// way round, would be a rule nobody can rely on.
@Test(arguments: [
  "ABCDE12345/com.example.app", "EXAMPLE123/com.example.app-helper_2+x~!", "0123456789/a",
  "apple/com.apple.Safari", "cdhash/0123456789abcdef0123456789abcdef01234567",
  "ABCDE12345/" + String(repeating: "a", count: 255),
  "TEAMID/com.example.app", "abcde12345/com.example.app", "Apple/com.apple.Safari",
  "CDHASH/0123456789abcdef0123456789abcdef01234567",
  "cdhash/0123456789ABCDEF0123456789ABCDEF01234567",
  "cdhash/0123456789abcdef0123456789abcdef0123456", "ABCDE12345/com example",
  "ABCDE12345/com.example/app", "ABCDE12345/com.example.app\n", "ABCDE12345/com.\u{435}xample",
  "ABCDE12345/" + String(repeating: "a", count: 256), "apple/", "cdhash/", "", "/",
  "com.example.app",
])
func schemaAndDecoderAgreeOnCodeIDs(text: String) throws {
  func replacing(_ old: String, in value: JSON) -> JSON {
    switch value {
    case .string(old): .string(text)
    case .array(let elements): .array(elements.map { replacing(old, in: $0) })
    case .object(let members): .object(members.mapValues { replacing(old, in: $0) })
    default: value
    }
  }
  let accepted = CodeID(text) != nil

  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  for call in [ControlCall.addRule, .importRules, .explainVerdict] {
    let sample = try JSON(JSONEncoder().encode(RequestEnvelope(sampleRequest(for: call))))
    let request = replacing("ABCDE12345/com.example.app", in: sample)
    #expect(request != sample || text == "ABCDE12345/com.example.app")
    #expect(((try? validator.validate(request)) != nil) == accepted, "\(call) schema")
    let decoded = try? JSONDecoder().decode(RequestEnvelope.self, from: request.data)
    #expect((decoded != nil) == accepted, "\(call) decoder")
  }

  let file = replacing("EXAMPLE123/com.example.browser", in: try JSON(sampleRulesFile.encoded()))
  let fileValidator = try SchemaValidator(schema: JSON(rulesFileSchema()))
  #expect(((try? fileValidator.validate(file)) != nil) == accepted, "rules file schema")
  #expect(((try? RulesFile(decoding: file.data)) != nil) == accepted, "rules file reader")
}

/// In an answer, a rule whose code ID is in no known form is not read at all, while a change in a
/// proposal that names one is kept as unknown, whole, and the rest of the proposal still reads.
@Test func answersNamingCodeInNoKnownForm() throws {
  func edited(_ value: some Encodable) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .withoutEscapingSlashes
    let text = String(decoding: try encoder.encode(value), as: UTF8.self)
    let edited = text.replacingOccurrences(
      of: "ABCDE12345/com.example.browser", with: "cdhash/ABCDE12345")
    #expect(edited != text)
    return Data(edited.utf8)
  }
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(Rule.self, from: edited(sampleRules[1]))
  }
  // The first and fifth changes carry that rule's definition.
  let proposal = try JSONDecoder().decode(Proposal.self, from: edited(sampleProposal))
  #expect(proposal.changes.count == sampleProposal.changes.count)
  for (index, (read, sent)) in zip(proposal.changes, sampleProposal.changes).enumerated() {
    if [0, 4].contains(index) {
      guard case .unknown = read else {
        Issue.record("Change \(index) read as a known change: \(read)")
        continue
      }
    } else {
      #expect(read == sent, "change \(index)")
    }
  }
}

/// The schema bounds an audit query's limit as the service does: 1 to 1,000.
@Test(arguments: [(0, false), (1, true), (1000, true), (1001, false), (-5, false)])
func schemaBoundsTheAuditLimit(limit: Int, accepted: Bool) throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  let request = #"{"apiVersion":1,"request":{"call":"listAudit","query":{"limit":\#(limit)}}}"#
  let valid = (try? validator.validate(JSON(Data(request.utf8)))) != nil
  #expect(valid == accepted)
}

/// The schema bounds a pause as the service does: 1 minute to a day, in a request and in a
/// proposal's change.
@Test(arguments: [(0, false), (1, true), (1440, true), (1441, false), (-5, false)])
func schemaBoundsAPause(minutes: Int, accepted: Bool) throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  let request = #"{"apiVersion":1,"request":{"call":"pauseFilter","minutes":\#(minutes)}}"#
  #expect(((try? validator.validate(JSON(Data(request.utf8)))) != nil) == accepted)
  let change = #"{"kind":"pauseFilter","minutes":\#(minutes)}"#
  #expect(
    ((try? JSONDecoder().decode(PolicyChange.self, from: Data(change.utf8))) != nil) == accepted)
}

@Test func schemaRefusesAStatedRole() throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  let request = #"{"apiVersion":1,"request":{"call":"getStatus","role":"admin"}}"#
  #expect(throws: SchemaViolation.self) {
    try validator.validate(JSON(Data(request.utf8)))
  }
}

/// `make schema` runs this test with `TINYBOUNCER_WRITE_SCHEMA=1` to regenerate the files.
@Test(arguments: [
  ("Schemas/control-api.schema.json", controlAPISchema()),
  ("Schemas/tinybouncer-rules.schema.json", rulesFileSchema()),
])
func committedSchemaIsUpToDate(path: String, generated: Data) throws {
  let committed = URL(filePath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appending(path: path)
  if ProcessInfo.processInfo.environment["TINYBOUNCER_WRITE_SCHEMA"] == "1" {
    try generated.write(to: committed)
    return
  }
  #expect(
    try Data(contentsOf: committed) == generated,
    "\(path) is out of date: run `make schema` and commit the result")
}
