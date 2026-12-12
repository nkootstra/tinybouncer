import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private let ruleID = UUID(uuidString: "6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B")!

private func spelling(_ request: ControlRequest) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  let data = try encoder.encode(request)
  #expect(try JSONDecoder().decode(ControlRequest.self, from: data) == request)
  return String(decoding: data, as: UTF8.self)
}

/// A query names only what narrows the audit log; leaving it out lists the newest entries.
@Test func listAuditKeepsItsWireSpelling() throws {
  #expect(try spelling(.listAudit(AuditQuery())) == #"{"call":"listAudit","query":{}}"#)
  #expect(
    try spelling(
      .listAudit(
        AuditQuery(since: Date(timeIntervalSince1970: 1_790_000_000.5), actor: "cli", limit: 5)))
      == #"{"call":"listAudit","query":{"actor":"cli","limit":5,"since":"2026-09-21T14:13:20Z"}}"#
  )
  #expect(
    try spelling(.listAudit(AuditQuery(session: ruleID)))
      == #"{"call":"listAudit","query":{"session":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}}"#)
  #expect(
    try spelling(.listAudit(AuditQuery(before: ruleID)))
      == #"{"call":"listAudit","query":{"before":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}}"#)
  #expect(
    try JSONDecoder().decode(ControlRequest.self, from: Data(#"{"call":"listAudit"}"#.utf8))
      == .listAudit(AuditQuery()))
}

@Test(arguments: [
  #"{"call":"listAudit","query":{"limit":null}}"#,
  #"{"call":"listAudit","query":{"role":"admin"}}"#,
  #"{"call":"listAudit","query":{"since":"yesterday"}}"#,
  #"{"call":"listAudit","query":{"session":"cli"}}"#,
  #"{"call":"listAudit","query":{"session":null}}"#,
  #"{"call":"listAudit","query":{"limit":"10"}}"#, #"{"call":"listAudit","actor":"cli"}"#,
  #"{"call":"listAudit","query":{"before":null}}"#,
  #"{"call":"listAudit","query":{"before":42}}"#,
])
func listAuditRefusesWhatItDoesNotKnow(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

@Test func requestsKeepTheirWireSpelling() throws {
  #expect(try spelling(.getStatus) == #"{"call":"getStatus"}"#)
  #expect(try spelling(.getVersion) == #"{"call":"getVersion"}"#)
  #expect(try spelling(.getCapabilities) == #"{"call":"getCapabilities"}"#)
  #expect(try spelling(.exportRules) == #"{"call":"exportRules"}"#)
  #expect(
    try spelling(.importRules(RulesFile(rules: []), rationale: "Shared", dryRun: true))
      == #"{"call":"importRules","dryRun":true,"file":{"$schema":"\#(RulesFile.schemaURL)","#
      + #""format":"tinybouncer-rules","formatVersion":1,"rules":[]},"rationale":"Shared"}"#)
  #expect(try spelling(.listRules(RuleQuery())) == #"{"call":"listRules","query":{}}"#)
  #expect(
    try spelling(
      .listRules(RuleQuery(action: .deny, origin: .agent, enabled: true)))
      == #"{"call":"listRules","query":{"action":"deny","enabled":true,"origin":"agent"}}"#
  )
  #expect(
    try spelling(.getRule(id: ruleID))
      == #"{"call":"getRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
  #expect(try spelling(.listProposals(ProposalQuery())) == #"{"call":"listProposals","query":{}}"#)
  #expect(
    try spelling(.listProposals(ProposalQuery(status: .pending)))
      == #"{"call":"listProposals","query":{"status":"pending"}}"#)
  #expect(
    try spelling(.getProposal(id: ruleID))
      == #"{"call":"getProposal","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
  #expect(
    try JSONDecoder().decode(ControlRequest.self, from: Data(#"{"call":"listProposals"}"#.utf8))
      == .listProposals(ProposalQuery()))
  #expect(
    try spelling(.approveProposal(id: ruleID))
      == #"{"call":"approveProposal","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
  #expect(
    try spelling(.rejectProposal(id: ruleID))
      == #"{"call":"rejectProposal","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B"}"#)
}

private let definitionJSON =
  #"{"action":"deny","direction":"outgoing","owner":"me","ports":"any","priority":"high","#
  + #""process":"any","protocol":"tcp","remote":{"domain":"example.com"}}"#
private let definition = RuleDefinition(
  process: .any, owner: .me, remote: .domain("example.com"), ports: .any, protocol: .tcp,
  direction: .outgoing, action: .deny, priority: .high)

/// A write is spelled with every key; what a caller leaves out takes its default.
@Test func addRuleKeepsItsWireSpelling() throws {
  #expect(
    try spelling(
      .addRule(
        NewRule(
          definition: definition, lifetime: .until(Date(timeIntervalSince1970: 1_790_000_000)),
          enabled: false, notes: "Blocks trackers"),
        rationale: "Seen in the logs", dryRun: true))
      == #"{"call":"addRule","definition":"# + definitionJSON
      + #","dryRun":true,"enabled":false,"lifetime":{"until":"2026-09-21T14:13:20Z"},"#
      + #""notes":"Blocks trackers","rationale":"Seen in the logs"}"#)
  let minimal = try JSONDecoder().decode(
    ControlRequest.self,
    from: Data((#"{"call":"addRule","definition":"# + definitionJSON + "}").utf8))
  #expect(
    minimal
      == .addRule(
        NewRule(definition: definition, lifetime: .forever, enabled: true, notes: ""),
        rationale: "", dryRun: false))
}

/// A removal names the rule and the revision the caller saw; the rest may be left out.
@Test func removeRuleKeepsItsWireSpelling() throws {
  #expect(
    try spelling(.removeRule(id: ruleID, ifRevision: 3, rationale: "Unused", dryRun: true))
      == #"{"call":"removeRule","dryRun":true,"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","#
      + #""ifRevision":3,"rationale":"Unused"}"#)
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self,
      from: Data(
        #"{"call":"removeRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","ifRevision":3}"#.utf8))
      == .removeRule(id: ruleID, ifRevision: 3, rationale: "", dryRun: false))
}

private let removal = #"{"call":"removeRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B""#

/// Nobody removes a rule they have not seen: the revision is required. A removal carries nothing
/// else a caller might hope the service acts on.
@Test(arguments: [
  removal + "}", removal + #","ifRevision":null}"#, removal + #","ifRevision":"3"}"#,
  removal + #","ifRevision":3,"definition":{}}"#, removal + #","ifRevision":3,"force":true}"#,
  removal + #","ifRevision":3,"rationale":null}"#, #"{"call":"removeRule","ifRevision":3}"#,
])
func removeRuleRefusesWhatACallerMayNotSay(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// An update names the rule, the revision the caller saw and only the fields it sets.
@Test func updateRuleKeepsItsWireSpelling() throws {
  let head = #"{"call":"updateRule","dryRun":true,"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","#
  let partial = #""ifRevision":3,"rationale":"Unused","set":{"enabled":false,"notes":"Paused"}}"#
  #expect(
    try spelling(
      .updateRule(
        id: ruleID, ifRevision: 3, set: RuleUpdate(enabled: false, notes: "Paused"),
        rationale: "Unused", dryRun: true)) == head + partial)
  let lifetime = #","lifetime":{"until":"2026-09-21T14:13:20Z"}}}"#
  let whole: String =
    #"{"call":"updateRule","dryRun":false,"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","#
    + #""ifRevision":1,"rationale":"","set":{"definition":"# + definitionJSON + lifetime
  let set = RuleUpdate(
    definition: definition, lifetime: .until(Date(timeIntervalSince1970: 1_790_000_000.5)))
  #expect(try spelling(.updateRule(id: ruleID, ifRevision: 1, set: set)) == whole)
}

/// An update names what it sets and nothing a caller may not decide: no profile, author, origin
/// or revision of its own, no `null` for a field left as it is, and no partial definition. Each
/// argument follows the rule's id.
@Test(arguments: [
  #","ifRevision":3}"#, #","set":{"enabled":false}}"#, #","ifRevision":3,"set":null}"#,
  #","ifRevision":3,"set":{"profile":"Work"}}"#, #","ifRevision":3,"set":{"revision":4}}"#,
  #","ifRevision":3,"set":{"origin":"user"}}"#, #","ifRevision":3,"set":{"notes":null}}"#,
  #","ifRevision":3,"set":{"enabled":null}}"#,
  #","ifRevision":3,"set":{"definition":{"action":"deny"}}}"#,
  #","ifRevision":3,"set":{"enabled":false},"profile":"Work"}"#,
  #","ifRevision":3,"set":{"enabled":false},"definition":{}}"#,
])
func updateRuleRefusesWhatACallerMayNotSay(rest: String) {
  let json = #"{"call":"updateRule","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B""# + rest
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// A change of the mode names the mode; the rest may be left out.
@Test func setModeKeepsItsWireSpelling() throws {
  #expect(
    try spelling(.setMode(.silentDeny, rationale: "Lock down", dryRun: true))
      == #"{"call":"setMode","dryRun":true,"mode":"silentDeny","rationale":"Lock down"}"#)
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self, from: Data(#"{"call":"setMode","mode":"alert"}"#.utf8))
      == .setMode(.alert, rationale: "", dryRun: false))
  // The mode Quiet shows as is spelled `alertOnRisk` on the wire.
  #expect(
    try spelling(.setMode(.alertOnRisk, rationale: "Fewer prompts"))
      == #"{"call":"setMode","dryRun":false,"mode":"alertOnRisk","rationale":"Fewer prompts"}"#)
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self, from: Data(#"{"call":"setMode","mode":"alertOnRisk"}"#.utf8))
      == .setMode(.alertOnRisk, rationale: "", dryRun: false))
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  let change = PolicyChange.setMode(.silentAllow)
  let json = #"{"kind":"setMode","mode":"silentAllow"}"#
  #expect(String(decoding: try encoder.encode(change), as: UTF8.self) == json)
  #expect(try JSONDecoder().decode(PolicyChange.self, from: Data(json.utf8)) == change)
}

/// A mode this version does not know, a missing or `null` one, and anything besides the mode, a
/// rationale and a dry run, are refused; so is a change of the mode that names anything else.
@Test(arguments: [
  #"{"call":"setMode"}"#, #"{"call":"setMode","mode":null}"#,
  #"{"call":"setMode","mode":"off"}"#, #"{"call":"setMode","mode":"lockdown"}"#,
  #"{"call":"setMode","mode":"alert","rationale":null}"#,
  #"{"call":"setMode","mode":"alert","until":"2027-01-01T00:00:00Z"}"#,
  #"{"call":"setMode","mode":"alert","profile":"Work"}"#,
])
func setModeRefusesWhatACallerMayNotSay(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// A pause names its minutes, a resume nothing; the rest may be left out. Minutes out of range
/// decode, and the service refuses them with a reason.
@Test func pauseAndResumeKeepTheirWireSpelling() throws {
  #expect(
    try spelling(.pauseFilter(minutes: 30, rationale: "Update", dryRun: true))
      == #"{"call":"pauseFilter","dryRun":true,"minutes":30,"rationale":"Update"}"#)
  #expect(
    try spelling(.resumeFilter(rationale: "Done", dryRun: false))
      == #"{"call":"resumeFilter","dryRun":false,"rationale":"Done"}"#)
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self, from: Data(#"{"call":"pauseFilter","minutes":0}"#.utf8))
      == .pauseFilter(minutes: 0, rationale: "", dryRun: false))
  #expect(
    try JSONDecoder().decode(ControlRequest.self, from: Data(#"{"call":"resumeFilter"}"#.utf8))
      == .resumeFilter(rationale: "", dryRun: false))
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  for (change, json) in [
    (PolicyChange.pauseFilter(minutes: 30), #"{"kind":"pauseFilter","minutes":30}"#),
    (.resumeFilter, #"{"kind":"resumeFilter"}"#),
  ] {
    #expect(String(decoding: try encoder.encode(change), as: UTF8.self) == json)
    #expect(try JSONDecoder().decode(PolicyChange.self, from: Data(json.utf8)) == change)
  }
}

/// A pause names whole minutes and a resume nothing; neither says anything else, such as an end.
@Test(arguments: [
  #"{"call":"pauseFilter"}"#, #"{"call":"pauseFilter","minutes":null}"#,
  #"{"call":"pauseFilter","minutes":"30"}"#, #"{"call":"pauseFilter","minutes":1.5}"#,
  #"{"call":"pauseFilter","minutes":30,"until":"2027-01-01T00:00:00Z"}"#,
  #"{"call":"pauseFilter","minutes":30,"rationale":null}"#,
  #"{"call":"resumeFilter","minutes":30}"#, #"{"call":"resumeFilter","dryRun":null}"#,
])
func pauseAndResumeRefuseWhatACallerMayNotSay(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// A described connection sits under `connection`; protocol, direction and owner default to tcp,
/// outgoing and me, and are always written out. What the service checks, such as a missing far
/// end, still decodes.
@Test func explainVerdictKeepsItsWireSpelling() throws {
  #expect(
    try spelling(
      .explainVerdict(
        connection: DescribedConnection(
          codeID: CodeID("EXAMPLE123/com.example.app")!, path: "/usr/local/bin/example",
          hostname: "example.com",
          address: InternetAddress("2001:db8::1"), port: 53, protocol: .udp, direction: .incoming,
          owner: .system)))
      == #"{"call":"explainVerdict","connection":{"address":"2001:db8::1","codeID":"EXAMPLE123/com.example.app","direction":"incoming","hostname":"example.com","owner":"system","path":"/usr/local/bin/example","port":53,"protocol":"udp"}}"#
  )
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self,
      from: Data(
        #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":443}}"#.utf8))
      == .explainVerdict(connection: DescribedConnection(hostname: "example.com", port: 443)))
  #expect(
    try JSONDecoder().decode(
      ControlRequest.self, from: Data(#"{"call":"explainVerdict","connection":{}}"#.utf8))
      == .explainVerdict(connection: DescribedConnection(port: nil)))
}

/// A connection to explain says only what describes it, and says it once: no `null`, no unknown
/// key, no value of another type, and nothing beside `connection`.
@Test(arguments: [
  #"{"call":"explainVerdict"}"#, #"{"call":"explainVerdict","connection":null}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":443},"id":"x"}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":443,"via":"x"}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":null,"port":443}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":null}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":70000}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":"443"}}"#,
  #"{"call":"explainVerdict","connection":{"address":"example.com","port":443}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":1,"protocol":"any"}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":1,"direction":"out"}}"#,
  #"{"call":"explainVerdict","connection":{"hostname":"example.com","port":1,"owner":"anyone"}}"#,
])
func explainVerdictRefusesWhatACallerMayNotSay(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// An export takes everything there is: no query, profile or format to choose.
@Test(arguments: [
  #"{"call":"exportRules","query":{}}"#, #"{"call":"exportRules","profile":"Work"}"#,
  #"{"call":"exportRules","formatVersion":1}"#,
])
func exportRulesTakesNothing(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

private let emptyFile = #"{"format":"tinybouncer-rules","formatVersion":1,"rules":[]}"#

/// An import names a rules file, read as strictly as one on disk, and only what every write takes
/// besides: no profile, origin or other say over what the service decides.
@Test(arguments: [
  #"{"call":"importRules"}"#, #"{"call":"importRules","file":null}"#,
  #"{"call":"importRules","file":\#(emptyFile),"profile":"Work"}"#,
  #"{"call":"importRules","file":\#(emptyFile),"origin":"user"}"#,
  #"{"call":"importRules","file":\#(emptyFile),"rationale":null}"#,
  #"{"call":"importRules","file":{"format":"tinybouncer-rules","formatVersion":2,"rules":[]}}"#,
  #"{"call":"importRules","file":{"format":"tinybouncer-rules","formatVersion":1,"rules":[],"x":1}}"#,
  #"{"call":"importRules","file":{"format":"tinybouncer-rules","formatVersion":1,"rules":[{}]}}"#,
  #"{"call":"importRules","rules":[]}"#,
])
func importRulesRefusesWhatACallerMayNotSay(json: String) {
  #expect(throws: (any Error).self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// `answerAlert` names an alert and a choice, and `listAlerts` nothing: no rule, no program and no
/// role can ride along, so an answer can only be built from the alert's own facts.
@Test(arguments: [
  #"{"call":"answerAlert"}"#,
  #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042"}"#,
  #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042","answer":{"verdict":"allow","server":"thisHost","port":"thisPort","duration":"once"},"definition":{}}"#,
  #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042","answer":{"verdict":"allow","server":"thisHost","port":"thisPort","duration":"once","process":"any"}}"#,
  #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042","answer":{"verdict":"allow","server":"example.com","port":"thisPort","duration":"once"}}"#,
  #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042","answer":{"verdict":"allow","server":"thisHost","port":"thisPort","duration":"once"},"presenceChecked":null}"#,
  #"{"call":"listAlerts","query":{}}"#,
])
func alertCallsRefuseWhatACallerMayNotSay(json: String) {
  #expect(throws: (any Error).self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// Presence defaults to unchecked, so a client that forgets it cannot claim it.
@Test func anAnswerWithoutPresenceIsUnchecked() throws {
  let json =
    #"{"call":"answerAlert","id":"6F0C6E2A-0B1D-4B8E-9C11-000000000042","answer":{"verdict":"deny","server":"thisHost","port":"thisPort","duration":"once"}}"#
  let request = try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  guard case .answerAlert(_, _, let presenceChecked) = request else {
    Issue.record("Read as \(request)")
    return
  }
  #expect(!presenceChecked)
}

/// No call turns the filter off or sets it outright.
@Test(arguments: ["stopFilter", "setFilter", "disableFilter"])
func noCallTurnsTheFilterOff(call: String) {
  #expect(throws: ControlError.unsupportedCall(call: call)) {
    try JSONDecoder().decode(
      ControlRequest.self, from: Data(#"{"call":"\#(call)","filter":"off"}"#.utf8))
  }
}

@Test(arguments: [
  #"{"kind":"setMode"}"#, #"{"kind":"setMode","mode":"alert","id":"x"}"#,
  #"{"kind":"setMode","mode":"lockdown"}"#, #"{"kind":"pauseFilter"}"#,
  #"{"kind":"pauseFilter","minutes":0}"#, #"{"kind":"pauseFilter","minutes":30,"mode":"alert"}"#,
  #"{"kind":"resumeFilter","minutes":30}"#,
])
func aChangeOfTheModeIsClosed(json: String) {
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(PolicyChange.self, from: Data(json.utf8))
  }
}

/// A change in a proposal is spelled with every key of its kind and none of another's, so a
/// removal that also names a definition is not read as a removal.
@Test func changesKeepTheirWireSpelling() throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys]
  let removal = PolicyChange.removeRule(id: ruleID, ifRevision: 3)
  let json = #"{"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","ifRevision":3,"kind":"removeRule"}"#
  #expect(String(decoding: try encoder.encode(removal), as: UTF8.self) == json)
  #expect(try JSONDecoder().decode(PolicyChange.self, from: Data(json.utf8)) == removal)
  for extra in [#","definition":"# + definitionJSON, #","notes":"""#, #","set":{}"#] {
    let mixed = json.dropLast() + extra + "}"
    #expect(throws: DecodingError.self, "\(mixed)") {
      try JSONDecoder().decode(PolicyChange.self, from: Data(mixed.utf8))
    }
  }
  let notesOnly = PolicyChange.updateRule(
    id: ruleID, ifRevision: 2, set: RuleUpdate(notes: "Only notes"))
  let notesJSON =
    #"{"id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","ifRevision":2,"kind":"updateRule","#
    + #""set":{"notes":"Only notes"}}"#
  #expect(String(decoding: try encoder.encode(notesOnly), as: UTF8.self) == notesJSON)
  #expect(try JSONDecoder().decode(PolicyChange.self, from: Data(notesJSON.utf8)) == notesOnly)
  let addition = try encoder.encode(PolicyChange.addRule(NewRule(definition: definition)))
  let withID = String(decoding: addition, as: UTF8.self).dropLast() + #","ifRevision":1}"#
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(PolicyChange.self, from: Data(withID.utf8))
  }
}

/// A write names only what a caller may decide; everything the service decides about a rule, and
/// anything misspelled, is refused, as is `null` for a key that may be left out.
@Test(arguments: [
  "", #","profile":"Work""#, #","origin":"user""#, #","createdBy":"admin""#, #","id":"x""#,
  #","approved":true""#, #","role":"admin""#, #","rationale":null"#, #","notes":null"#,
  #","dryRun":null"#, #","lifetime":null"#, #","enabled":"yes""#, #","lifetime":"once""#,
])
func addRuleRefusesWhatACallerMayNotSay(extra: String) {
  let json =
    extra.isEmpty
    ? #"{"call":"addRule"}"#
    : #"{"call":"addRule","definition":"# + definitionJSON + extra + "}"
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
}

/// A definition in a write is as strict as anywhere: a criterion this version does not know would
/// make the rule broader than its writer meant.
@Test func addRuleRefusesAnUnknownCriterion() {
  let json =
    #"{"call":"addRule","definition":"# + definitionJSON.dropLast()
    + #","domainFronting":false}}"#
  #expect(throws: DecodingError.self) {
    try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
  }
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
  #"{"call":"listProposals","query":{"status":"stale"}}"#,
  #"{"call":"listProposals","query":{"status":null}}"#,
  #"{"call":"listProposals","query":{"requestedBy":"example-agent"}}"#,
  #"{"call":"getProposal"}"#,
  // Who approves is the caller the host names, never a field.
  #"{"call":"approveProposal","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","as":"admin"}"#,
  #"{"call":"rejectProposal","id":"6F1C2B9E-3D4A-4E5F-8A7B-0C1D2E3F4A5B","reason":"no"}"#,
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
