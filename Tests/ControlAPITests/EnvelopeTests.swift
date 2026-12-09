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
  #expect(throws: ControlError.unsupportedVersion(requested: 2)) {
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
    ControlError.notPermitted(requiredRole: .editor),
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
  (.unsupportedVersion(requested: 2), #"{"code":"unsupportedVersion","requested":2}"#),
])
func errorsKeepTheirCodes(error: ControlError, json: String) throws {
  let envelope = ResponseEnvelope(.failure(error))
  let wire = try compactJSON(envelope)
  #expect(wire == #"{"apiVersion":1,"error":"# + json + "}")
  #expect(try decode(ResponseEnvelope.self, wire) == envelope)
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
