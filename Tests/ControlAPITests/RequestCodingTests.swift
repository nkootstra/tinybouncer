import ControlAPI
import Foundation
import Testing

private let ruleID = UUID(uuidString: "6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B")!

private func spelling(_ request: ControlRequest) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  let data = try encoder.encode(request)
  #expect(try JSONDecoder().decode(ControlRequest.self, from: data) == request)
  return String(decoding: data, as: UTF8.self)
}

@Test func requestsKeepTheirWireSpelling() throws {
  #expect(try spelling(.getStatus) == #"{"call":"getStatus"}"#)
  #expect(try spelling(.getVersion) == #"{"call":"getVersion"}"#)
  #expect(try spelling(.getCapabilities) == #"{"call":"getCapabilities"}"#)
  #expect(try spelling(.listRules(RuleQuery())) == #"{"call":"listRules","query":{}}"#)
  #expect(
    try spelling(
      .listRules(RuleQuery(action: .deny, origin: .agent, enabled: true)))
      == #"{"call":"listRules","query":{"action":"deny","enabled":true,"origin":"agent"}}"#
  )
  #expect(
    try spelling(.getRule(id: ruleID))
      == #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
}

@Test func listRulesWithoutAFilterListsEverything() throws {
  let request = try JSONDecoder().decode(
    ControlRequest.self, from: Data(#"{"call":"listRules"}"#.utf8))
  #expect(request == .listRules(RuleQuery()))
}

/// The service takes the caller's role from its code signature; a request that tries to state one,
/// or carries any field the call does not define, is refused rather than silently ignored.
@Test(arguments: [
  #"{"call":"getStatus","role":"admin"}"#,
  #"{"call":"listRules","query":{"role":"admin"}}"#,
  #"{"call":"listRules","filter":{}}"#,
  // A pending change is a proposal, not a flag on a rule.
  #"{"call":"listRules","query":{"approved":false}}"#,
  #"{"call":"listRules","query":{"action":"quarantine"}}"#,
  #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","role":"admin"}"#,
  #"{"call":"getRule"}"#,
  #"{"call":5}"#,
  #"{}"#,
])
func requestsWithUnknownOrMissingFieldsAreRefused(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

private let combiningE = String(repeating: "e\u{301}", count: 40)

/// A call this version does not know is named back to the caller, whatever fields it carries, so
/// a newer client can tell it apart from a malformed request. The name is cut to 64 Unicode
/// scalars, since one character can hold any number of them.
@Test(arguments: [
  (#"{"call":"setRole","role":"admin"}"#, "setRole"),
  (#"{"call":"listConnections"}"#, "listConnections"),
  (#"{"call":"\#(String(repeating: "x", count: 100))"}"#, String(repeating: "x", count: 64)),
  (#"{"call":"\#(combiningE)"}"#, String(repeating: "e\u{301}", count: 32)),
])
func unknownCallsAreUnsupported(json: String, call: String) {
  #expect(throws: ControlError.unsupportedCall(call: call)) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}
