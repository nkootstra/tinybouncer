import Foundation
import Testing
import TinyBouncerCore

/// Stable key order and unescaped paths, as the CLI prints JSON.
private func prettyEncoder() -> JSONEncoder {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
  return encoder
}

private func compactEncoder() -> JSONEncoder {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  return encoder
}

/// Encodes compactly, checks the value survives a round trip, and returns the JSON text.
private func spelling<Value: Codable & Equatable>(_ value: Value) throws -> String {
  let data = try compactEncoder().encode(value)
  #expect(try JSONDecoder().decode(Value.self, from: data) == value)
  return String(decoding: data, as: UTF8.self)
}

private func decode<Value: Decodable>(_ type: Value.Type, _ json: String) throws -> Value {
  try JSONDecoder().decode(type, from: Data(json.utf8))
}

/// A new rule starts at revision 1, and its criteria sit under `definition`, apart from what the
/// service keeps about the rule.
@Test func fullyPopulatedRuleKeepsItsEncoding() throws {
  let rule = Rule(
    id: try #require(UUID(uuidString: "6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B")),
    definition: RuleDefinition(
      process: .codeID(CodeID("ABCDE12345/com.example.browser")!),
      via: .path("/usr/libexec/example-helper"),
      owner: .me,
      remote: .ip(try #require(IPRange("2001:db8::/32"))),
      ports: .only([PortRange(443), try #require(PortRange(8000, through: 8100))]),
      protocol: .tcp,
      direction: .outgoing,
      action: .allow,
      priority: .high),
    lifetime: .until(Date(timeIntervalSince1970: 1_800_000_000)),
    profile: "Work",
    enabled: true,
    origin: .agent,
    notes: "Proposed during setup",
    createdBy: "setup-assistant",
    createdAt: Date(timeIntervalSince1970: 1_790_000_000)
  )
  let golden = """
    {
      "createdAt" : "2026-09-21T14:13:20Z",
      "createdBy" : "setup-assistant",
      "definition" : {
        "action" : "allow",
        "direction" : "outgoing",
        "owner" : "me",
        "ports" : [
          "443",
          "8000-8100"
        ],
        "priority" : "high",
        "process" : {
          "codeID" : "ABCDE12345/com.example.browser"
        },
        "protocol" : "tcp",
        "remote" : {
          "ip" : "2001:db8::/32"
        },
        "via" : {
          "path" : "/usr/libexec/example-helper"
        }
      },
      "enabled" : true,
      "id" : "6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B",
      "lifetime" : {
        "until" : "2027-01-15T08:00:00Z"
      },
      "notes" : "Proposed during setup",
      "origin" : "agent",
      "profile" : "Work",
      "revision" : 1
    }
    """
  let encoded = String(decoding: try prettyEncoder().encode(rule), as: UTF8.self)
  #expect(encoded == golden)
  #expect(try decode(Rule.self, golden) == rule)
}

@Test func everyCriterionKeepsItsSpelling() throws {
  let address = try #require(IPRange("192.0.2.7"))
  let ports = PortMatch.only([PortRange(22), PortRange(81), PortRange(80), PortRange(80)])
  let lifetimes: [RuleLifetime] = [.untilQuit, .untilLogout, .forever]

  #expect(try spelling(ProcessMatch.any) == #""any""#)
  #expect(try spelling(ProcessMatch.path("/bin/example")) == #"{"path":"/bin/example"}"#)
  #expect(try spelling(RemoteMatch.any) == #""any""#)
  #expect(try spelling(RemoteMatch.localNetwork) == #""localNetwork""#)
  #expect(try spelling(RemoteMatch.host("api.example.com")) == #"{"host":"api.example.com"}"#)
  #expect(try spelling(RemoteMatch.domain("example.com")) == #"{"domain":"example.com"}"#)
  #expect(try spelling(RemoteMatch.ip(address)) == #"{"ip":"192.0.2.7"}"#)
  #expect(try spelling(PortMatch.any) == #""any""#)
  #expect(try spelling(ports) == #"["22","80-81"]"#)
  #expect(try spelling(OwnerMatch.allCases) == #"["me","system","anyone"]"#)
  #expect(try spelling(ProtocolMatch.allCases) == #"["any","tcp","udp","icmp"]"#)
  #expect(try spelling(DirectionMatch.allCases) == #"["outgoing","incoming","both"]"#)
  #expect(try spelling(RuleAction.allCases) == #"["allow","deny","ask"]"#)
  #expect(try spelling(RulePriority.allCases) == #"["normal","high"]"#)
  #expect(
    try spelling(RuleOrigin.allCases) == #"["user","alert","agent","import","blocklist","builtIn"]"#
  )
  #expect(try spelling(lifetimes) == #"["untilQuit","untilLogout","forever"]"#)
}

/// The fixture rule with `edit` applied through the property setters.
private func edited(_ edit: (inout Rule) -> Void) -> Rule {
  var edited = rule()
  edit(&edited)
  return edited
}

private func expectRoundTrip(_ original: Rule) throws {
  #expect(try JSONDecoder().decode(Rule.self, from: try JSONEncoder().encode(original)) == original)
}

/// JSON keeps whole seconds, so a rule holds whole seconds too: otherwise it would differ from
/// itself after a save and load, and rules made in the same second would not sort by id.
@Test(arguments: [
  rule(createdAt: Date(timeIntervalSince1970: 1_790_000_000.5)),
  rule(lifetime: .until(Date(timeIntervalSince1970: 1_800_000_000.5))),
  edited { $0.createdAt = Date(timeIntervalSince1970: 1_790_000_000.999) },
  edited { $0.createdAt = Date(timeIntervalSince1970: -0.5) },
  edited { $0.lifetime = .until(Date(timeIntervalSince1970: 1_800_000_000.999)) },
])
func ruleWithFractionalSecondsSurvivesARoundTrip(original: Rule) throws {
  try expectRoundTrip(original)
}

/// Hand-written JSON may carry fractional seconds; they are dropped on load for the same reason.
@Test(arguments: [("14:13:20Z", "14:13:20.75Z"), ("08:00:00Z", "08:00:00.75Z")])
func ruleLoadedWithFractionalSecondsSurvivesARoundTrip(original: String, replacement: String)
  throws
{
  let edited = plainRuleJSON.replacingOccurrences(of: original, with: replacement)
  #expect(edited != plainRuleJSON)
  try expectRoundTrip(try decode(Rule.self, edited))
}

/// Rules come from imports, agents and blocklists, so malformed values must fail to decode rather
/// than trap or be read as something else.
@Test(arguments: [
  #"{"lifetime":"someday"}"#,
  // One connection is an answer to an alert, not a rule.
  #"{"lifetime":"once"}"#,
  #"{"lifetime":{"until":"next week"}}"#,
  #"{"process":"none"}"#,
  #"{"process":{"codeID":"A/b","path":"/bin/x"}}"#,
  // A code ID no process can have would make the rule match nothing.
  #"{"process":{"codeID":"TEAMID/com.example.app"}}"#,
  #"{"process":{"codeID":"abcde12345/com.example.app"}}"#,
  #"{"process":{"codeID":"cdhash/0123456789ABCDEF0123456789ABCDEF01234567"}}"#,
  #"{"process":{"codeID":"ABCDE12345/com example"}}"#,
  #"{"process":{"codeID":"com.example.app"}}"#,
  #"{"process":{"codeID":""}}"#,
  #"{"process":{"codeID":7}}"#,
  #"{"remote":{"cidr":"10.0.0.0/8"}}"#,
  #"{"remote":{"ip":"10.0.0.0/33"}}"#,
  #"{"ports":[]}"#,
  #"{"ports":["8100-8000"]}"#,
  #"{"ports":["65536"]}"#,
  #"{"ports":["+80"]}"#,
  #"{"ports":[80]}"#,
  #"{"remote":{"domain":"*.example.com"}}"#,
  #"{"remote":{"host":"*.example.com"}}"#,
  #"{"remote":{"domain":".example.com"}}"#,
  #"{"remote":{"domain":""}}"#,
  #"{"remote":{"host":""}}"#,
  #"{"remote":{"domain":"."}}"#,
  #"{"remote":{"host":"api example.com"}}"#,
  #"{"remote":{"domain":"exämple.com"}}"#,
  #"{"remote":{"domain":"a..b"}}"#,
  #"{"remote":{"domain":"example.com.."}}"#,
  #"{"remote":{"domain":"\#(String(repeating: "a", count: 64)).com"}}"#,
  #"{"remote":{"host":"\#(longestName)a"}}"#,
])
func rejectsMalformedRuleValues(json: String) {
  #expect(throws: DecodingError.self) { try decode(RuleFields.self, json) }
}

private let plainRuleJSON = """
  {"createdAt":"2026-09-21T14:13:20Z","createdBy":"test",\
  "definition":{"action":"deny","direction":"both","owner":"anyone","ports":"any",\
  "priority":"normal","process":{"codeID":"ABCDE12345/com.example.browser"},"protocol":"any",\
  "remote":{"domain":"example.com"}},"enabled":true,"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B",\
  "lifetime":{"until":"2027-01-15T08:00:00Z"},"notes":"","origin":"user","revision":1}
  """

/// An unknown key in the definition or the lifetime is refused wherever it sits: a misspelled
/// optional key such as `vai` would otherwise drop the restriction it was meant to add and make the
/// rule broader. Record fields belong beside the definition, so one inside it is unknown too. A
/// `via` left out is no via, but a null one is refused, as the schema refuses it.
@Test(arguments: [
  (#""remote":{"domain":"example.com"}"#, #""remote":{"domain":"example.com","evil":1}"#),
  (#""protocol":"any""#, #""protocol":"any","vai":{"codeID":"ABCDE12345/com.example.helper"}"#),
  (#""protocol":"any""#, #""protocol":"any","evil":1"#),
  (#""process":{"codeID""#, #""process":{"evil":1,"codeID""#),
  (#""lifetime":{"until""#, #""lifetime":{"evil":1,"until""#),
  (#""protocol":"any""#, #""protocol":"any","profile":"Work""#),
  (#""protocol":"any""#, #""protocol":"any","via":null"#),
])
func rejectsUnknownKeysInARuleDefinition(original: String, replacement: String) throws {
  _ = try decode(Rule.self, plainRuleJSON)
  let edited = plainRuleJSON.replacingOccurrences(of: original, with: replacement)
  #expect(edited != plainRuleJSON)
  #expect(throws: DecodingError.self) { try decode(Rule.self, edited) }
}

/// The record around the definition is the service's answer, so a field a newer service adds
/// beside the definition is ignored, even one named like a criterion: criteria count only inside
/// the definition. No request carries a record, so nothing a client sends is read this way.
@Test(arguments: [
  #""profle":"Work""#,
  #""evil":1"#,
  #""via":{"codeID":"ABCDE12345/com.example.helper"}"#,
  #""approved":false"#,
])
func ignoresUnknownKeysBesideARuleDefinition(field: String) throws {
  let edited = plainRuleJSON.replacingOccurrences(of: #""notes":"""#, with: #""notes":"","# + field)
  #expect(edited != plainRuleJSON)
  #expect(try decode(Rule.self, edited) == (try decode(Rule.self, plainRuleJSON)))
}

/// Four labels of 63, 63, 63 and 61 bytes: 253 bytes, the longest a DNS name can be.
private let longestName = [63, 63, 63, 61].map { String(repeating: "a", count: $0) }
  .joined(separator: ".")

/// The edges of what a host or domain rule accepts, so the checks above refuse only names no
/// connection could ever have.
@Test(arguments: [
  "example.com.", "API.Example.COM", "_dmarc.example.com", "xn--bcher-kva.example",
  "\(String(repeating: "a", count: 63)).com", longestName, longestName + ".",
])
func acceptsHostnamesThatCanMatch(name: String) throws {
  #expect(try decode(RemoteMatch.self, #"{"host":"\#(name)"}"#) == .host(DNSName(name)))
  #expect(try decode(RemoteMatch.self, #"{"domain":"\#(name)"}"#) == .domain(DNSName(name)))
}

/// A host or domain is kept lowercased and without a trailing dot, however it was written, so names
/// that cover the same connections are equal values and encode the same way. Only ASCII is folded,
/// as matching folds only ASCII.
@Test(arguments: [
  (RemoteMatch.host("Example.COM."), RemoteMatch.host("example.com"), #"{"host":"example.com"}"#),
  (.host("API.example.com"), .host("api.example.com"), #"{"host":"api.example.com"}"#),
  (.host("api.example.com."), .host("api.example.com"), #"{"host":"api.example.com"}"#),
  (.domain("Example.COM."), .domain("example.com"), #"{"domain":"example.com"}"#),
  (
    .domain("_DMARC.Example.com"), .domain("_dmarc.example.com"),
    #"{"domain":"_dmarc.example.com"}"#
  ),
  (
    .domain("XN--BCHER-KVA.example"), .domain("xn--bcher-kva.example"),
    #"{"domain":"xn--bcher-kva.example"}"#
  ),
  (.host("ÄPI.Example"), .host("Äpi.example"), #"{"host":"Äpi.example"}"#),
])
func hostAndDomainNamesAreCanonical(written: RemoteMatch, canonical: RemoteMatch, json: String)
  throws
{
  #expect(written == canonical)
  #expect(written.hashValue == canonical.hashValue)
  #expect(String(decoding: try compactEncoder().encode(written), as: UTF8.self) == json)
}

/// Decoding accepts any case and a trailing dot, and keeps the canonical form.
@Test(arguments: [
  (#"{"host":"Example.COM."}"#, RemoteMatch.host("example.com"), #"{"host":"example.com"}"#),
  (#"{"domain":"WWW.Example.com"}"#, .domain("www.example.com"), #"{"domain":"www.example.com"}"#),
])
func decodedNamesAreCanonical(written: String, expected: RemoteMatch, json: String) throws {
  let decoded = try decode(RemoteMatch.self, written)
  #expect(decoded == expected)
  #expect(String(decoding: try compactEncoder().encode(decoded), as: UTF8.self) == json)
}

/// Two rules that differ only in how a name is written are the same rule.
@Test func rulesWithDifferentlyWrittenNamesAreEqual() {
  let id = UUID()
  #expect(
    rule(id: id, remote: .domain("Example.COM.")) == rule(id: id, remote: .domain("example.com")))
  #expect(
    rule(id: id, remote: .host("example.com")) != rule(id: id, remote: .domain("example.com")))
}

/// Decodes whichever rule fields a snippet carries.
private struct RuleFields: Decodable {
  var lifetime: RuleLifetime?
  var process: ProcessMatch?
  var remote: RemoteMatch?
  var ports: PortMatch?
}
