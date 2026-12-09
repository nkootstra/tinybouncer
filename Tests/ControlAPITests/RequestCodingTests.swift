import ControlAPI
import Foundation
import Testing

private let ruleID = UUID(uuidString: "6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B")!

private func spelling(_ request: Request) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  let data = try encoder.encode(request)
  #expect(try JSONDecoder().decode(Request.self, from: data) == request)
  return String(decoding: data, as: UTF8.self)
}

@Test func requestsKeepTheirWireSpelling() throws {
  #expect(try spelling(.getStatus) == #"{"call":"getStatus"}"#)
  #expect(try spelling(.getVersion) == #"{"call":"getVersion"}"#)
  #expect(try spelling(.getCapabilities) == #"{"call":"getCapabilities"}"#)
  #expect(try spelling(.listRules(RuleFilter())) == #"{"call":"listRules","filter":{}}"#)
  #expect(
    try spelling(
      .listRules(RuleFilter(action: .deny, origin: .agent, enabled: true, approved: false)))
      == #"{"call":"listRules","filter":{"action":"deny","approved":false,"enabled":true,"origin":"agent"}}"#
  )
  #expect(
    try spelling(.getRule(id: ruleID))
      == #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
}

@Test func listRulesWithoutAFilterListsEverything() throws {
  let request = try JSONDecoder().decode(Request.self, from: Data(#"{"call":"listRules"}"#.utf8))
  #expect(request == .listRules(RuleFilter()))
}

/// The service takes the caller's role from its code signature; a request that tries to state one,
/// or carries any field the call does not define, is refused rather than silently ignored.
@Test(arguments: [
  #"{"call":"getStatus","role":"admin"}"#,
  #"{"call":"listRules","filter":{"role":"admin"}}"#,
  #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","role":"admin"}"#,
  #"{"call":"setRole","role":"admin"}"#,
  #"{"call":"getRule"}"#,
  #"{}"#,
])
func requestsWithUnknownOrMissingFieldsAreRefused(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(Request.self, from: Data(json.utf8))
  }
}
