import ControlAPI
import ControlAPISchema
import Foundation
import SchemaValidation
import Testing
import TinyBouncerCore

// What flows toward the service is closed, what flows from it is open, and a rule's definition
// and lifetime are closed both ways. Every definition is decided here: a new one fails
// `everyDefinitionIsClosedOrOpen` until it is put in one list. An enum is a closed definition;
// where a newer service may send a new value, the place that uses it is open.
private let closedDefinitions: Set<String> = [
  "RequestEnvelope", "Request", "Call", "RuleQuery", "Role", "FilterState", "OperationMode",
  "AgentAccess", "AgentNarrowAllow", "ExtensionHealth", "StoreIssue", "AuditIssue",
  "RuleDefinition", "ProcessMatch",
  "OwnerMatch",
  "RemoteMatch",
  "PortMatch",
  "ProtocolMatch", "DirectionMatch", "RuleAction", "RulePriority", "RuleLifetime", "RuleOrigin",
  // A change is closed like a rule definition; where a proposal holds one, any value is kept.
  "PolicyChange", "ChangeStatus", "ChangeEffect", "ProposalStatus", "ProposalQuery",
  // Toward the service in a request, and part of a change in a proposal.
  "RuleUpdate", "AuditQuery", "AuditAction", "AuditReason", "AuditResult",
  // What a client claims in a request envelope; an audit entry keeps the claim in an open object.
  "ClaimedClient",
  // A kind of caller; the identity that holds one keeps a value it does not know.
  "CallerKind",
  // A connection to explain, toward the service; the enums an explanation holds as open values.
  "DescribedConnection", "NetworkProtocol", "Direction", "ProcessOwner", "Verdict",
  "VerdictSource", "PrecedenceStep", "InactiveReason",
  // A rules file is closed both ways, in an export as on disk.
  "RulesFile", "RulesFileEntry", "RulesFileLifetime",
  // An answer to an alert is a choice sent toward the service and kept in the audit log; the
  // kinds and statuses an alert holds are open values where it uses them.
  "AlertChoice", "AlertVerdict", "AlertServer", "AlertPort", "AlertDuration", "AlertKind",
  "AlertStatus",
]
private let openDefinitions: Set<String> = [
  "ResponseEnvelope", "Response", "ControlError", "Status", "Version", "Capabilities", "Rule",
  "ChangeOutcome", "Proposal", "ProposalResolution", "AuditEntry", "AuditActor", "AuditPage",
  "CallerIdentity", "CallerUser", "CallerCode", "CallerObserved", "CallerExecutable",
  "VerdictExplanation", "ExplainedRule",
  "RulesExport", "ImportOutcome", "ConnectionAlert", "AlertOutcome", "AnsweredAlert",
]

private func definitions() throws -> [String: JSON] {
  guard case .object(let root) = try JSON(controlAPISchema()),
    case .object(let defs)? = root["$defs"]
  else { throw SchemaViolation(description: "No $defs") }
  return defs
}

/// Every subschema of `schema` that is not behind a `$ref`, `schema` included.
private func inlineSchemas(of schema: JSON) -> [[String: JSON]] {
  guard case .object(let keywords) = schema else { return [] }
  var nested: [JSON] = []
  if case .object(let properties)? = keywords["properties"] { nested += properties.values }
  if let items = keywords["items"] { nested.append(items) }
  for keyword in ["oneOf", "anyOf"] {
    if case .array(let branches)? = keywords[keyword] { nested += branches }
  }
  return [keywords] + nested.flatMap(inlineSchemas(of:))
}

/// A closed definition refuses unknown keys in every object and has no branch for values it does
/// not know; an open definition refuses no unknown key.
@Test func everyDefinitionIsClosedOrOpen() throws {
  let defs = try definitions()
  #expect(closedDefinitions.isDisjoint(with: openDefinitions))
  #expect(closedDefinitions.union(openDefinitions) == Set(defs.keys))
  for (name, definition) in defs {
    let schemas = inlineSchemas(of: definition)
    let objects = schemas.filter { $0["type"] == .string("object") }
    if closedDefinitions.contains(name) {
      #expect(objects.allSatisfy { $0["additionalProperties"] == .bool(false) }, "\(name)")
      #expect(schemas.allSatisfy { $0["anyOf"] == nil }, "\(name)")
    } else {
      #expect(objects.allSatisfy { $0["additionalProperties"] == nil }, "\(name)")
    }
  }
}

/// A rules file is closed everywhere: every object refuses unknown keys and no place has a branch
/// for values a reader does not know, the document's own root included.
@Test func everyRulesFileDefinitionIsClosed() throws {
  let schema = try JSON(rulesFileSchema())
  guard case .object(let root) = schema, case .object(let defs)? = root["$defs"] else {
    throw SchemaViolation(description: "No $defs")
  }
  #expect(defs.count > 1)
  for (name, definition) in defs.map({ ($0.key, $0.value) }) + [("root", schema)] {
    let schemas = inlineSchemas(of: definition)
    let objects = schemas.filter { $0["type"] == .string("object") }
    #expect(objects.allSatisfy { $0["additionalProperties"] == .bool(false) }, "\(name)")
    #expect(schemas.allSatisfy { $0["anyOf"] == nil }, "\(name)")
  }
}

/// A request is checked strictly and a rule record is read tolerantly, so no request may carry a
/// record: a rule a client sends is a `RuleDefinition`.
@Test func noRequestCarriesARuleRecord() throws {
  let defs = try definitions()
  func references(in schema: JSON) -> [String] {
    switch schema {
    case .object(let members):
      let own: [String] =
        if case .string(let reference)? = members["$ref"] {
          [String(reference.dropFirst("#/$defs/".count))]
        } else {
          []
        }
      return own + members.values.flatMap(references(in:))
    case .array(let elements): return elements.flatMap(references(in:))
    default: return []
    }
  }
  var reachable: Set<String> = []
  var pending = ["RequestEnvelope"]
  while let name = pending.popLast() {
    guard reachable.insert(name).inserted, let definition = defs[name] else { continue }
    pending += references(in: definition)
  }
  #expect(reachable.contains("Request"))
  #expect(reachable.contains("RuleQuery"))
  #expect(!reachable.contains("Rule"))
}

private let unknownKey = "fieldFromANewerVersion"
private let unknownValue = JSON.string("valueFromANewerVersion")
/// Every other kind of JSON value, for the places a newer service may fill with something this
/// version does not know: there, a value of another type is not a newer value of the same field.
private let otherKinds: [JSON] = [
  .integer(7), .object([unknownKey: unknownValue]), .array([unknownValue]), .null, .bool(true),
]

extension JSON {
  /// The paths of every object in this value, this value included.
  fileprivate var objectPaths: [[PathStep]] {
    switch self {
    case .object(let members):
      [[]] + members.flatMap { key, value in value.objectPaths.map { [.key(key)] + $0 } }
    case .array(let elements):
      elements.enumerated().flatMap { index, element in
        element.objectPaths.map { [.index(index)] + $0 }
      }
    default: []
    }
  }

  /// This value with `change` applied to the value at `path`.
  fileprivate func changing(at path: ArraySlice<PathStep>, _ change: (inout JSON) -> Void) -> JSON {
    guard let step = path.first else {
      var copy = self
      change(&copy)
      return copy
    }
    switch (self, step) {
    case (.object(var members), .key(let key)):
      members[key] = members[key]?.changing(at: path.dropFirst(), change)
      return .object(members)
    case (.array(var elements), .index(let index)):
      elements[index] = elements[index].changing(at: path.dropFirst(), change)
      return .array(elements)
    default:
      return self
    }
  }
}

/// Every way a newer version could extend `document`: an unknown key in each object, and an
/// unknown value at each place the schema allows only listed values, added next to the others
/// where that place is an element of a list. At each place that keeps values it does not know, a
/// value of every other kind too. And `null` at every key an object that refuses unknown keys may
/// leave out: there, null is not a way of leaving it out.
private func mutations(of document: JSON, in validation: Validation) -> [(String, JSON)] {
  let keys = document.objectPaths.map { path in
    (
      "unknown key at \(path.map(\.description).joined())",
      document.changing(at: path[...]) {
        if case .object(var members) = $0 {
          members[unknownKey] = unknownValue
          $0 = .object(members)
        }
      }
    )
  }
  let values = validation.enumPositions.map { path in
    let place = path.map(\.description).joined()
    if case .index? = path.last {
      return (
        "unknown element beside \(place)",
        document.changing(at: path.dropLast()) {
          if case .array(let elements) = $0 { $0 = .array(elements + [unknownValue]) }
        }
      )
    }
    return ("unknown value at \(place)", document.changing(at: path[...]) { $0 = unknownValue })
  }
  let kinds = validation.openPositions.flatMap { path in
    otherKinds.map { kind in
      (
        "\(kind) at \(path.map(\.description).joined())",
        document.changing(at: path[...]) { $0 = kind }
      )
    }
  }
  let nulls = validation.optionalClosedKeys.compactMap { path -> (String, JSON)? in
    guard case .key(let name)? = path.last else { return nil }
    return (
      "null at \(path.map(\.description).joined())",
      document.changing(at: path.dropLast()) {
        if case .object(var members) = $0 {
          members[name] = .null
          $0 = .object(members)
        }
      }
    )
  }
  return keys + values + kinds + nulls
}

/// The schema and the decoder a client or the service really uses must agree on every extension
/// a newer version could make; where they accept it, the value read is the original or keeps
/// what it did not know as unknown. Returns the places that keep values they do not know.
@discardableResult
private func expectAgreement<Envelope: Codable & Equatable>(
  on original: Envelope, validator: SchemaValidator,
  carriesUnknown: (Envelope) -> Bool
) throws -> Set<[PathStep]> {
  let document = try JSON(JSONEncoder().encode(original))
  let validation = try validator.validate(document)
  for (mutation, mutated) in mutations(of: document, in: validation) {
    let schemaAccepts = (try? validator.validate(mutated)) != nil
    let decoded = try? JSONDecoder().decode(Envelope.self, from: mutated.data)
    #expect(
      schemaAccepts == (decoded != nil),
      "\(mutation): schema \(schemaAccepts ? "accepts" : "refuses"), decoder \(decoded == nil ? "refuses" : "accepts") \(mutated)"
    )
    if let decoded {
      #expect(decoded == original || carriesUnknown(decoded), "\(mutation): read as \(decoded)")
    }
  }
  return validation.openPositions
}

extension Open {
  var isUnknown: Bool {
    if case .unknown = self { true } else { false }
  }
}

extension Proposal {
  /// Whether it keeps a status or a change this version did not know.
  fileprivate var carriesUnknown: Bool {
    status.isUnknown || changes.contains(where: \.isUnknown)
  }
}

/// Whether the answer keeps something it did not know: an unknown value or error code.
private func carriesUnknown(_ envelope: ResponseEnvelope) -> Bool {
  switch envelope.result {
  case .success(.status(let status)):
    status.filter.isUnknown || status.mode.isUnknown || status.extensionHealth.isUnknown
      || status.storeIssue?.isUnknown == true || status.agentAccess?.isUnknown == true
      || status.agentNarrowAllow?.isUnknown == true || status.auditIssue?.isUnknown == true
  case .success(.change(let outcome)):
    outcome.status.isUnknown || outcome.effect?.isUnknown == true
      || outcome.mode?.isUnknown == true || outcome.filter?.isUnknown == true
      || outcome.agentAccess?.isUnknown == true || outcome.agentNarrowAllow?.isUnknown == true
      || outcome.proposal?.carriesUnknown == true
  case .success(.imported(let outcome)):
    outcome.status.isUnknown || outcome.effect?.isUnknown == true
      || outcome.proposal?.carriesUnknown == true
  case .success(.proposals(let proposals)): proposals.contains(where: \.carriesUnknown)
  case .success(.proposal(let proposal)): proposal.carriesUnknown
  case .success(.resolution(let resolution)): resolution.proposal.carriesUnknown
  case .success(.audit(let entries, _)):
    entries.contains {
      $0.action.isUnknown || $0.result.isUnknown || $0.actor.role?.isUnknown == true
        || $0.actor.identity.kind.isUnknown || $0.beforeMode?.isUnknown == true
        || $0.afterMode?.isUnknown == true || $0.beforeFilter?.isUnknown == true
        || $0.afterFilter?.isUnknown == true || $0.beforeAgentAccess?.isUnknown == true
        || $0.afterAgentAccess?.isUnknown == true
        || $0.beforeAgentNarrowAllow?.isUnknown == true
        || $0.afterAgentNarrowAllow?.isUnknown == true || $0.reason?.isUnknown == true
        || $0.answered.map { $0.alert.kind.isUnknown || $0.alert.status.isUnknown } == true
    }
  case .success(.alerts(let alerts)):
    alerts.contains { $0.kind.isUnknown || $0.status.isUnknown }
  case .success(.explanation(let explanation)):
    explanation.verdict.isUnknown || explanation.decidedBy.isUnknown
      || explanation.mode.isUnknown || explanation.filter.isUnknown
      || explanation.storeIssue?.isUnknown == true
      || (explanation.outranked + explanation.inactive + [explanation.rule].compactMap { $0 })
        .contains { $0.lostOn?.isUnknown == true || $0.inactiveBecause?.isUnknown == true }
  case .failure(.notPending(let status)): status.isUnknown
  case .failure(.notPermitted(let role)): role.isUnknown
  case .failure(.unrecognized): true
  default: false
  }
}

/// Requests are closed, so every extension of one is refused by both. Answers are open except for
/// rule definitions and lifetimes, so an extension is accepted by both unless it lands in one. A
/// value of another type where an answer keeps unknown values is accepted by both only where any
/// value is allowed, the status's `filter` and a proposal's changes; elsewhere a newer value is
/// still a string.
@Test func schemaAndDecoderAgreeOnEveryExtension() throws {
  let validator = try SchemaValidator(schema: JSON(controlAPISchema()))
  for envelope in sampleRequestEnvelopes {
    try expectAgreement(on: envelope, validator: validator) { _ in false }
  }
  var open: Set<String> = []
  for result in sampleResults {
    let positions = try expectAgreement(
      on: ResponseEnvelope(result), validator: validator, carriesUnknown: carriesUnknown)
    open.formUnion(positions.compactMap { $0.last?.description })
  }
  #expect(
    open.isSuperset(of: [
      "/filter", "/mode", "/extensionHealth", "/requiredRole", "/status", "/effect", "/0",
    ]))
}

/// A rules file is closed, so every extension of one is refused by the schema and the reader
/// alike: an unknown key at any level, and an unknown value in place of every listed one,
/// `format` and `formatVersion` included.
@Test func rulesFileSchemaAndDecoderAgreeOnEveryExtension() throws {
  let validator = try SchemaValidator(schema: JSON(rulesFileSchema()))
  let open = try expectAgreement(on: sampleRulesFile, validator: validator) { _ in false }
  #expect(open.isEmpty)
}
