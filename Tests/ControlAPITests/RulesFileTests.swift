import ControlAPI
import ControlAPISchema
import Foundation
import SchemaValidation
import Testing
import TinyBouncerCore

private let until = Date(timeIntervalSince1970: 1_800_000_000)

/// Entries that between them use every form of every criterion and every field of an entry.
let sampleRulesFile = RulesFile(rules: [
  RulesFile.Entry(
    definition: RuleDefinition(
      process: .codeID(CodeID("EXAMPLE123/com.example.browser")!), owner: .me,
      remote: .domain("example.com"),
      ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: .allow,
      priority: .normal),
    notes: "Web browsing"),
  RulesFile.Entry(
    definition: RuleDefinition(
      process: .any, owner: .anyone, remote: .ip(IPRange("192.0.2.0/24")!), ports: .any,
      protocol: .any, direction: .both, action: .deny, priority: .high),
    enabled: false, lifetime: .until(until)),
  RulesFile.Entry(
    definition: RuleDefinition(
      process: .path("/usr/bin/curl"), via: .codeID(CodeID("EXAMPLE123/com.example.helper")!),
      owner: .system, remote: .host("api.example.org"),
      ports: .only([PortRange(8000, through: 8100)!]), protocol: .udp, direction: .incoming,
      action: .ask, priority: .normal)),
  RulesFile.Entry(
    definition: RuleDefinition(
      process: .any, owner: .anyone, remote: .localNetwork, ports: .any, protocol: .icmp,
      direction: .both, action: .allow, priority: .normal)),
])

private let golden = """
  {
    "$schema" : "https://raw.githubusercontent.com/nkootstra/tinybouncer/main/Schemas/tinybouncer-rules.schema.json",
    "format" : "tinybouncer-rules",
    "formatVersion" : 1,
    "rules" : [
      {
        "definition" : {
          "action" : "allow",
          "direction" : "outgoing",
          "owner" : "me",
          "ports" : [
            "443"
          ],
          "priority" : "normal",
          "process" : {
            "codeID" : "EXAMPLE123/com.example.browser"
          },
          "protocol" : "tcp",
          "remote" : {
            "domain" : "example.com"
          }
        },
        "enabled" : true,
        "lifetime" : "forever",
        "notes" : "Web browsing"
      },
      {
        "definition" : {
          "action" : "deny",
          "direction" : "both",
          "owner" : "anyone",
          "ports" : "any",
          "priority" : "high",
          "process" : "any",
          "protocol" : "any",
          "remote" : {
            "ip" : "192.0.2.0/24"
          }
        },
        "enabled" : false,
        "lifetime" : {
          "until" : "2027-01-15T08:00:00Z"
        },
        "notes" : ""
      }
    ]
  }

  """

/// Every key spelled out and sorted, two-space indented, with a trailing newline: the same rules
/// always give the same bytes, and the bytes read back as the same rules.
@Test func rulesFileKeepsItsEncoding() throws {
  let file = RulesFile(rules: Array(sampleRulesFile.rules.prefix(2)))
  #expect(String(decoding: try file.encoded(), as: UTF8.self) == golden)
  #expect(try RulesFile(decoding: Data(golden.utf8)) == file)
}

private let browsingDefinition = """
  {"action":"allow","direction":"outgoing","owner":"me","ports":["443"],"priority":"normal",\
  "process":{"codeID":"EXAMPLE123/com.example.browser"},"protocol":"tcp",\
  "remote":{"domain":"example.com"}}
  """
private let browsing = #"{"definition":"# + browsingDefinition + "}"
private let blocked = """
  {"definition":{"action":"deny","direction":"both","owner":"anyone","ports":"any",\
  "priority":"high","process":"any","protocol":"any","remote":{"ip":"192.0.2.0/24"}},\
  "enabled":false,"lifetime":{"until":"2027-01-15T08:00:00Z"},"notes":"Blocked range"}
  """

private func file(_ entries: String...) -> String {
  #"{"format":"tinybouncer-rules","formatVersion":1,"rules":["# + entries.joined(separator: ",")
    + "]}"
}

/// A file as people write it: only the definition is required, and `$schema` may point anywhere.
@Test func entriesWithoutOptionalKeysTakeTheirDefaults() throws {
  let written = file(browsing, blocked).replacingOccurrences(
    of: "{\"format\"", with: #"{"$schema":"rules.schema.json","format""#)
  let read = try RulesFile(decoding: Data(written.utf8))
  #expect(read.rules.count == 2)
  #expect(read.rules[0] == RulesFile.Entry(definition: sampleRulesFile.rules[0].definition))
  #expect(
    read.rules[1]
      == RulesFile.Entry(
        definition: sampleRulesFile.rules[1].definition, notes: "Blocked range", enabled: false,
        lifetime: .until(until)))
}

private func manyRules(_ count: Int) -> String {
  file(Array(repeating: browsing, count: count).joined(separator: ","))
}

struct Refusal: Sendable, CustomTestStringConvertible {
  var testDescription: String
  var json: String
  var kind: RulesFileError.Kind
  var path: String
  /// False where only the reader can tell, such as a name no connection can have.
  var schemaRefuses: Bool

  init(
    _ name: String, _ json: String, _ kind: RulesFileError.Kind, at path: String,
    schemaRefuses: Bool = true
  ) {
    testDescription = name
    self.json = json
    self.kind = kind
    self.path = path
    self.schemaRefuses = schemaRefuses
  }

  /// The valid file with `original` replaced by `replacement`.
  init(
    _ name: String, replacing original: String, with replacement: String,
    _ kind: RulesFileError.Kind, at path: String, schemaRefuses: Bool = true
  ) {
    self.init(
      name, validFile.replacingOccurrences(of: original, with: replacement), kind, at: path,
      schemaRefuses: schemaRefuses)
  }
}

private let validFile = file(browsing, blocked)

private let refusals: [Refusal] = [
  Refusal(
    "unknown key at the top", replacing: #"{"format""#, with: #"{"comment":"x","format""#,
    .unknownKey, at: "comment"),
  Refusal(
    "unknown key in an entry", replacing: #""notes":"Blocked range""#,
    with: #""notes":"Blocked range","tags":[]"#, .unknownKey, at: "rules[1].tags"),
  Refusal(
    "unknown key in a definition", replacing: #"{"action":"allow""#,
    with: #"{"country":"NL","action":"allow""#, .unknownKey, at: "rules[0].definition.country"),
  Refusal(
    "unknown key in a criterion", replacing: #"{"domain":"example.com"}"#,
    with: #"{"domain":"example.com","port":1}"#, .unknownKey,
    at: "rules[0].definition.remote.port"),
  Refusal(
    "unknown key in a lifetime", replacing: #"{"until":"2027-01-15T08:00:00Z"}"#,
    with: #"{"until":"2027-01-15T08:00:00Z","zone":"CET"}"#, .unknownKey,
    at: "rules[1].lifetime.zone"),
  Refusal(
    "a newer format version", replacing: #""formatVersion":1"#, with: #""formatVersion":2"#,
    .unsupportedFormat, at: "formatVersion"),
  Refusal(
    "a newer format version with keys this version does not know",
    replacing: #""formatVersion":1"#, with: #""formatVersion":2,"signature":"…""#,
    .unsupportedFormat, at: "formatVersion"),
  Refusal(
    "an older format version", replacing: #""formatVersion":1"#, with: #""formatVersion":0"#,
    .unsupportedFormat, at: "formatVersion"),
  Refusal(
    "another format", replacing: #""tinybouncer-rules""#, with: #""tinybouncer-profile""#,
    .unsupportedFormat, at: "format"),
  Refusal(
    "an approval", replacing: #""notes":"Blocked range""#,
    with: #""notes":"Blocked range","approved":true"#, .unknownKey, at: "rules[1].approved"),
  Refusal(
    "an id", replacing: browsing,
    with: #"{"id":"6F0C6E2A-0B1D-4B8E-9C11-000000000001","definition":"# + browsingDefinition
      + "}", .unknownKey, at: "rules[0].id"),
  Refusal(
    "a profile", replacing: #""enabled":false"#, with: #""enabled":false,"profile":"Work""#,
    .unknownKey, at: "rules[1].profile"),
  Refusal(
    "an origin", replacing: #""enabled":false"#, with: #""enabled":false,"origin":"user""#,
    .unknownKey, at: "rules[1].origin"),
  Refusal(
    "an author", replacing: #""enabled":false"#, with: #""enabled":false,"createdBy":"me""#,
    .unknownKey, at: "rules[1].createdBy"),
  Refusal(
    "a creation date", replacing: #""enabled":false"#,
    with: #""enabled":false,"createdAt":"2026-01-01T00:00:00Z""#, .unknownKey,
    at: "rules[1].createdAt"),
  Refusal(
    "a revision", replacing: #""enabled":false"#, with: #""enabled":false,"revision":3"#,
    .unknownKey, at: "rules[1].revision"),
  Refusal(
    "a lifetime until the app quits", replacing: #"{"until":"2027-01-15T08:00:00Z"}"#,
    with: #""untilQuit""#, .invalidValue, at: "rules[1].lifetime"),
  Refusal(
    "a lifetime until logout", replacing: #"{"until":"2027-01-15T08:00:00Z"}"#,
    with: #""untilLogout""#, .invalidValue, at: "rules[1].lifetime"),
  Refusal(
    "a lifetime of one connection", replacing: #"{"until":"2027-01-15T08:00:00Z"}"#,
    with: #""once""#, .invalidValue, at: "rules[1].lifetime"),
  Refusal(
    "a domain no connection can have", replacing: #""example.com""#,
    with: #""*.example.com""#, .invalidValue, at: "rules[0].definition.remote.domain",
    schemaRefuses: false),
  Refusal(
    "an unknown action", replacing: #""action":"deny""#, with: #""action":"quarantine""#,
    .invalidValue, at: "rules[1].definition.action"),
  Refusal(
    "notes that are null", replacing: #""notes":"Blocked range""#, with: #""notes":null"#,
    .invalidValue, at: "rules[1].notes"),
  Refusal(
    "enabled that is null", replacing: #""enabled":false"#, with: #""enabled":null"#,
    .invalidValue, at: "rules[1].enabled"),
  Refusal(
    "a via that is null", replacing: #"{"action":"allow""#, with: #"{"via":null,"action":"allow""#,
    .invalidValue, at: "rules[0].definition.via"),
  Refusal(
    "a lifetime that is null", replacing: #"{"until":"2027-01-15T08:00:00Z"}"#, with: "null",
    .invalidValue, at: "rules[1].lifetime"),
  Refusal(
    "a schema that is not a string", replacing: #"{"format""#,
    with: #"{"$schema":1,"format""#, .invalidValue, at: "$schema"),
  Refusal(
    "an entry without a definition", replacing: browsing, with: #"{"notes":"x"}"#, .missingKey,
    at: "rules[0].definition"),
  Refusal(
    "no rules", #"{"format":"tinybouncer-rules","formatVersion":1}"#, .missingKey, at: "rules"),
  Refusal("no format", #"{"formatVersion":1,"rules":[]}"#, .missingKey, at: "format"),
  Refusal(
    "rules that are not a list", #"{"format":"tinybouncer-rules","formatVersion":1,"rules":{}}"#,
    .invalidValue, at: "rules"),
  Refusal(
    "more rules than a file holds", manyRules(RulesFile.maximumRules + 1), .tooManyRules,
    at: "rules"),
  Refusal("not JSON", "rules: []", .notJSON, at: ""),
]

/// A file is refused as a whole, naming where the first problem is, and the schema refuses it
/// too where it can say so. Nothing in it is skipped: a skipped deny rule would let its traffic
/// through.
@Test(arguments: refusals)
func rulesFilesAreRefusedWhole(_ refusal: Refusal) throws {
  _ = try RulesFile(decoding: Data(validFile.utf8))
  #expect(refusal.json != validFile)
  #expect {
    try RulesFile(decoding: Data(refusal.json.utf8))
  } throws: { error in
    guard let error = error as? RulesFileError else { return false }
    return error.kind == refusal.kind && error.path == refusal.path
  }
  guard refusal.kind != .notJSON else { return }
  let validator = try SchemaValidator(schema: JSON(rulesFileSchema()))
  let schemaAccepts = (try? validator.validate(JSON(Data(refusal.json.utf8)))) != nil
  #expect(schemaAccepts != refusal.schemaRefuses)
}

@Test func aFileMayHoldTheMaximumNumberOfRules() throws {
  let read = try RulesFile(decoding: Data(manyRules(RulesFile.maximumRules).utf8))
  #expect(read.rules.count == RulesFile.maximumRules)
}

/// Guards the hand-written schema against drifting from the Codable types: the samples validate
/// and between them take every branch and fill every property.
@Test func everyRulesFileVariantMatchesTheSchema() throws {
  let validator = try SchemaValidator(schema: JSON(rulesFileSchema()))
  let taken = try validator.validate(JSON(sampleRulesFile.encoded())).taken
  #expect(validator.alternatives.subtracting(taken).sorted() == [])
}

private let readme = URL(filePath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
  .appending(path: "README.md")

/// The example in the README is a file this release reads, exactly as it writes it.
@Test func readmeRulesFileExampleIsReadAsWritten() throws {
  var blocks: [String] = []
  var current: String?
  for line in try String(contentsOf: readme, encoding: .utf8).split(
    separator: "\n", omittingEmptySubsequences: false)
  {
    if line == "```json" {
      current = ""
    } else if line == "```", let block = current {
      blocks.append(block)
      current = nil
    } else if current != nil {
      current! += line + "\n"
    }
  }
  let examples = blocks.filter { $0.contains(#""format" : "tinybouncer-rules""#) }
  #expect(examples.count == 1)
  let example = try #require(examples.first)
  try SchemaValidator(schema: JSON(rulesFileSchema())).validate(JSON(Data(example.utf8)))
  let read = try RulesFile(decoding: Data(example.utf8))
  #expect(String(decoding: try read.encoded(), as: UTF8.self) == example)
}
