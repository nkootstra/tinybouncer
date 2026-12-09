import ControlAPI
import ControlAPISchema
import Foundation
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
  rule(process: .codeID("ABCDE12345/com.example.browser"), via: .path("/usr/libexec/helper")),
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
  {
    // As a client reads a newer service's status.
    var status = FirewallStatus(
      filter: .running, mode: .alert, extensionHealth: .healthy, productVersion: "9.0.0")
    status.filter = .unknown(.object(["drainingUntil": .string("2027-01-01T00:00:00Z")]))
    status.mode = .unknown(.string("lockdown"))
    status.extensionHealth = .unknown(.string("updating"))
    return status
  }(),
]

let sampleResults: [Result<ControlResponse, ControlError>] =
  sampleStatuses.map { .success(.status($0)) } + [
    .success(.version(ServiceVersion(productVersion: "0.1.0"))),
    .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases)))),
    .success(.rules(sampleRules)),
    .success(.rule(sampleRules[1])),
    .failure(.notPermitted(requiredRole: .known(.admin))),
    .failure(.notPermitted(requiredRole: .unknown(.string("auditor")))),
    .failure(.needsApproval(proposalID: UUID())),
    .failure(.notFound),
    .failure(.invalidRequest(reason: "Unknown field")),
    .failure(.unavailable),
    .failure(.unsupportedVersion(requested: 2, supported: [1])),
    .failure(.unsupportedCall(call: "listConnections")),
    .failure(.unrecognized(code: "quotaExceeded")),
  ]

let sampleRequests: [ControlRequest] =
  ControlCall.allCases.map(sampleRequest(for:)) + [
    .listRules(RuleQuery(action: .allow, origin: .user, enabled: false))
  ]

/// Every sample as it goes over the wire, encoded by the real Codable implementations.
private func sampleEnvelopes() throws -> [Data] {
  let encoder = JSONEncoder()
  return try sampleRequests.map { try encoder.encode(RequestEnvelope($0)) }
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
