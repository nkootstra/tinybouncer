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
  #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","role":"admin"}"#,
  #"{"call":"setRole","role":"admin"}"#,
  #"{"call":"getRule"}"#,
  #"{}"#,
])
func requestsWithUnknownOrMissingFieldsAreRefused(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}
