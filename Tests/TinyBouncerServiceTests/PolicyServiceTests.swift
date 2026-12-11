import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let state = PolicyState(
  rules: [], filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "0.1.0")

/// One request for each call. The switch has no default, so a new call does not compile until it
/// has a sample here, which puts it through the role and capability tests below.
private func sampleRequest(for call: ControlCall) -> ControlRequest {
  switch call {
  case .getStatus: .getStatus
  case .getVersion: .getVersion
  case .getCapabilities: .getCapabilities
  case .listRules: .listRules(RuleQuery())
  case .getRule: .getRule(id: UUID())
  case .addRule: .addRule(NewRule(definition: sampleDefinition(action: .deny)))
  case .removeRule: .removeRule(id: UUID(), ifRevision: 1)
  case .updateRule: .updateRule(id: UUID(), ifRevision: 1, set: RuleUpdate(enabled: false))
  case .listProposals: .listProposals(ProposalQuery())
  case .getProposal: .getProposal(id: UUID())
  case .approveProposal: .approveProposal(id: UUID())
  case .rejectProposal: .rejectProposal(id: UUID())
  case .listAudit: .listAudit(AuditQuery())
  case .setMode: .setMode(.silentDeny)
  case .pauseFilter: .pauseFilter(minutes: 30)
  case .resumeFilter: .resumeFilter()
  case .explainVerdict:
    .explainVerdict(connection: DescribedConnection(hostname: "example.com", port: 443))
  case .exportRules: .exportRules
  case .importRules:
    .importRules(RulesFile(rules: [RulesFile.Entry(definition: sampleDefinition(action: .deny))]))
  case .setAgentAccess: .setAgentAccess(.off)
  case .setAgentNarrowAllow: .setAgentNarrowAllow(.on)
  case .listAlerts: .listAlerts
  case .answerAlert:
    .answerAlert(
      id: UUID(),
      answer: AlertChoice(verdict: .deny, server: .thisHost, port: .thisPort, duration: .once))
  }
}

/// Sends raw bytes to a fresh service and reads the answer the way a client would, so every
/// answer in these tests is also checked to be a valid response envelope.
private func send(_ bytes: Data, as role: CallerRole = .reader) async throws -> Result<
  ControlResponse, ControlError
> {
  let reply = await PolicyService(state: state).handle(
    bytes, caller: Caller(role: role, name: "test"))
  let envelope = try JSONDecoder().decode(ResponseEnvelope.self, from: reply)
  #expect(
    try JSONDecoder().decode(ResponseEnvelope.self, from: JSONEncoder().encode(envelope))
      == envelope)
  return envelope.result
}

private func send(_ request: ControlRequest, as role: CallerRole) async throws -> Result<
  ControlResponse, ControlError
> {
  try await send(JSONEncoder().encode(RequestEnvelope(request)), as: role)
}

/// The expectation is computed from each call's minimum role, so a reader is refused `addRule`
/// and an agent `approveProposal` here before the service looks at what they name.
@Test(arguments: ControlCall.allCases, CallerRole.allCases)
func serviceAnswersExactlyTheRolesACallPermits(call: ControlCall, role: CallerRole) async throws {
  let result = try await send(sampleRequest(for: call), as: role)
  if role >= call.minimumRole {
    if case .failure(.notPermitted) = result {
      Issue.record("\(role) was refused \(call)")
    }
  } else {
    #expect(result == .failure(.notPermitted(requiredRole: .known(call.minimumRole))))
  }
}

@Test func capabilitiesListEveryCallTheServiceAnswers() async throws {
  let result = try await send(.getCapabilities, as: .reader)
  #expect(result == .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases)))))
  for call in ControlCall.allCases {
    if case .failure(.invalidRequest) = try await send(sampleRequest(for: call), as: .reader) {
      Issue.record("\(call) is listed but not answered")
    }
  }
}

private let notAnEnvelope = ControlError.invalidRequest(
  reason: "The request is not a valid Control API request envelope")

/// The handler gets bytes from any local process that can reach it, so each of these must come
/// back as an error envelope rather than a crash, a thrown error or an answer.
@Test(arguments: [
  ("", notAnEnvelope),
  ("not json", notAnEnvelope),
  ("[]", notAnEnvelope),
  (
    #"{"apiVersion":2,"request":{"call":"getStatus"}}"#,
    .unsupportedVersion(requested: 2, supported: [1])
  ),
  (
    #"{"apiVersion":1,"request":{"call":"removeAllRules","everything":true}}"#,
    .unsupportedCall(call: "removeAllRules")
  ),
  (#"{"apiVersion":1,"request":{"call":5}}"#, notAnEnvelope),
  (#"{"apiVersion":1,"request":{"call":"getStatus"},"role":"admin"}"#, notAnEnvelope),
  (#"{"apiVersion":1,"request":{"call":"getStatus","role":"admin"}}"#, notAnEnvelope),
  (#"{"apiVersion":1,"request":{"call":"getRule","id":"not-a-uuid"}}"#, notAnEnvelope),
])
func hostileRequestsGetAnErrorEnvelope(json: String, expected: ControlError) async throws {
  #expect(try await send(Data(json.utf8)) == .failure(expected))
}

/// A rule naming code no process can have would match nothing, so a request that carries one is
/// refused like any malformed request, whether it adds a rule, replaces a definition, imports a
/// rules file or describes a connection to explain.
@Test(arguments: [
  ControlRequest.addRule(NewRule(definition: sampleDefinition(action: .deny))),
  .updateRule(
    id: UUID(), ifRevision: 1, set: RuleUpdate(definition: sampleDefinition(action: .allow))),
  .importRules(RulesFile(rules: [RulesFile.Entry(definition: sampleDefinition(action: .deny))])),
  .explainVerdict(
    connection: DescribedConnection(
      codeID: CodeID("ABCDE12345/com.example.app")!, hostname: "example.com", port: 443)),
])
func aRequestNamingCodeInNoKnownFormIsRefused(request: ControlRequest) async throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = .withoutEscapingSlashes
  let valid = String(decoding: try encoder.encode(RequestEnvelope(request)), as: UTF8.self)
  #expect(try await send(Data(valid.utf8), as: .admin) != .failure(notAnEnvelope))
  for codeID in ["cdhash/0123456789ABCDEF0123456789ABCDEF01234567", "TEAMID/com.example.app"] {
    let edited = valid.replacingOccurrences(of: "ABCDE12345/com.example.app", with: codeID)
    #expect(edited != valid)
    #expect(try await send(Data(edited.utf8), as: .admin) == .failure(notAnEnvelope))
  }
}

/// Padding a valid request with whitespace shows that the size alone decides the refusal.
@Test func requestsAboveTheSizeCapAreRefusedUnread() async throws {
  let request = Data(#"{"apiVersion":1,"request":{"call":"getVersion"}}"#.utf8)
  func padded(to size: Int) -> Data {
    request + Data(repeating: UInt8(ascii: " "), count: size - request.count)
  }
  let cap = PolicyService.maximumRequestSize
  #expect(
    try await send(padded(to: cap)) == .success(.version(ServiceVersion(productVersion: "0.1.0"))))
  #expect(
    try await send(padded(to: cap + 1))
      == .failure(.invalidRequest(reason: "The request is larger than \(cap) bytes")))
}
