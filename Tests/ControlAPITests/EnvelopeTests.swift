import ControlAPI
import Foundation
import Testing

private let proposalID = UUID(uuidString: "0A1B2C3D-4E5F-4061-8293-A4B5C6D7E8F9")!

private func compactJSON<Value: Encodable>(_ value: Value) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  return String(decoding: try encoder.encode(value), as: UTF8.self)
}

private func decode<Value: Decodable>(_ type: Value.Type, _ json: String) throws -> Value {
  try JSONDecoder().decode(type, from: Data(json.utf8))
}

@Test func requestEnvelopeCarriesTheAPIVersion() throws {
  let envelope = RequestEnvelope(.getStatus)
  let json = try compactJSON(envelope)
  #expect(json == #"{"apiVersion":1,"request":{"call":"getStatus"}}"#)
  #expect(try decode(RequestEnvelope.self, json) == envelope)
}

/// A request from a newer client is refused for its version before its body is read, so the
/// client learns to downgrade rather than being told its request is malformed.
@Test func requestForAnotherAPIVersionIsUnsupported() {
  let json = #"{"apiVersion":2,"request":{"call":"listConnections","since":"yesterday"},"extra":1}"#
  #expect(throws: ControlError.unsupportedVersion(requested: 2, supported: [1])) {
    try decode(RequestEnvelope.self, json)
  }
}

@Test(arguments: [
  #"{"request":{"call":"getStatus"}}"#,
  #"{"apiVersion":"1","request":{"call":"getStatus"}}"#,
  #"{"apiVersion":1}"#,
  #"{"apiVersion":1,"request":{"call":"getStatus"},"role":"admin"}"#,
])
func malformedRequestEnvelopesAreRefused(json: String) {
  #expect(throws: DecodingError.self) {
    try decode(RequestEnvelope.self, json)
  }
}

/// The codes are what the CLI turns into exit codes and agents branch on, so their spelling is
/// part of the contract.
@Test(arguments: [
  (
    ControlError.notPermitted(requiredRole: .known(.editor)),
    #"{"code":"notPermitted","requiredRole":"editor"}"#
  ),
  (
    .needsApproval(proposalID: proposalID),
    #"{"code":"needsApproval","proposalID":"0A1B2C3D-4E5F-4061-8293-A4B5C6D7E8F9"}"#
  ),
  (.notFound, #"{"code":"notFound"}"#),
  (
    .invalidRequest(reason: "Unknown field"), #"{"code":"invalidRequest","reason":"Unknown field"}"#
  ),
  (.unavailable, #"{"code":"unavailable"}"#),
  (
    .unsupportedVersion(requested: 2, supported: [1]),
    #"{"code":"unsupportedVersion","requested":2,"supported":[1]}"#
  ),
  (
    .unsupportedCall(call: "listConnections"),
    #"{"call":"listConnections","code":"unsupportedCall"}"#
  ),
])
func errorsKeepTheirCodes(error: ControlError, json: String) throws {
  let envelope = ResponseEnvelope(.failure(error))
  let wire = try compactJSON(envelope)
  #expect(wire == #"{"apiVersion":1,"error":"# + json + "}")
  #expect(try decode(ResponseEnvelope.self, wire) == envelope)
}

/// A client reads every error object that has a code. One it does not know, or whose details it
/// cannot read, is `unrecognized` with that code; it ignores fields it does not know. A service
/// cannot make a client report `undecodableAnswer`, which only the client itself decides.
@Test(arguments: [
  (#"{"code":"quotaExceeded","retryAfter":30}"#, ControlError.unrecognized(code: "quotaExceeded")),
  (#"{"code":"undecodableAnswer"}"#, .unrecognized(code: "undecodableAnswer")),
  (#"{"code":"invalidRequest"}"#, .unrecognized(code: "invalidRequest")),
  (#"{"code":"unsupportedVersion","requested":1}"#, .unrecognized(code: "unsupportedVersion")),
  (#"{"code":"notFound","hint":"check the id"}"#, .notFound),
  (
    #"{"code":"notPermitted","requiredRole":"auditor"}"#,
    .notPermitted(requiredRole: .unknown(.string("auditor")))
  ),
])
func errorsFromANewerServiceAreRead(json: String, expected: ControlError) throws {
  #expect(try decode(ControlError.self, json) == expected)
}

/// Errors the client makes itself encode in the same form, so `--json` can report them.
@Test(arguments: [
  (ControlError.unrecognized(code: "quotaExceeded"), #"{"code":"quotaExceeded"}"#),
  (.undecodableAnswer, #"{"code":"undecodableAnswer"}"#),
])
func clientErrorsEncodeTheirCode(error: ControlError, json: String) throws {
  #expect(try compactJSON(error) == json)
}

@Test func responseEnvelopeCarriesTheAPIVersion() throws {
  let envelope = ResponseEnvelope(.success(.version(ServiceVersion(productVersion: "0.1.0"))))
  let json = try compactJSON(envelope)
  #expect(
    json == #"{"apiVersion":1,"response":{"version":{"apiVersion":1,"productVersion":"0.1.0"}}}"#)
  #expect(try decode(ResponseEnvelope.self, json) == envelope)
}

@Test(arguments: [
  #"{"apiVersion":1}"#,
  #"{"apiVersion":1,"response":{"version":{"apiVersion":1,"productVersion":"0.1.0"}},"error":{"code":"notFound"}}"#,
  #"{"apiVersion":1,"response":{"listConnections":[]}}"#,
])
func responseEnvelopeHoldsExactlyOneOutcome(json: String) {
  #expect(throws: DecodingError.self) {
    try decode(ResponseEnvelope.self, json)
  }
}

/// An older client talking to a newer service ignores calls it does not know instead of failing,
/// so it can still use the ones it does.
@Test func capabilitiesIgnoreCallsTheClientDoesNotKnow() throws {
  let capabilities = try decode(
    ServiceCapabilities.self, #"{"calls":["getStatus","listConnections"]}"#)
  #expect(capabilities.calls == [.getStatus])
}

/// A value the client does not know is kept as it came, malformed known values included, and
/// written back unchanged, so `--json` and the MCP server pass on exactly what the service said.
@Test(arguments: [
  #"{"apiVersion":1,"extensionHealth":"updating","filter":"draining","mode":"lockdown","productVersion":"9.0.0"}"#,
  #"{"apiVersion":2,"extensionHealth":7,"filter":{"pausedUntil":"soon"},"mode":null,"productVersion":"9.0.0"}"#,
  #"{"apiVersion":1,"extensionHealth":"healthy","filter":{"pausedUntil":"2027-01-01T00:00:00Z","reason":"update"},"mode":["alert"],"productVersion":"9.0.0"}"#,
])
func unknownStatusValuesAreKeptAsReceived(json: String) throws {
  let status = try decode(FirewallStatus.self, json)
  #expect(status.filter.isUnknown)
  #expect(status.mode.isUnknown)
  #expect(try compactJSON(status) == json)
}
