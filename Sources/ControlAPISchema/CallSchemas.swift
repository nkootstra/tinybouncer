import ControlAPI
import Foundation
import TinyBouncerCore

// One call's parameters and one call's answer as documents of their own, built from the same
// definitions as `controlAPISchema()`: the input and output schemas of the MCP server's tools.

/// The JSON Schema of the parameters of `call` as one closed object, with `descriptions[name]` on
/// each parameter `name`, and the types it refers to under `$defs`. Canonical bytes, like
/// `controlAPISchema()`.
///
/// The parameters are those that sit next to `call` in a request, except that a call taking a
/// query (`listRules`, `listProposals`, `listAudit`) takes the query's criteria themselves, so the
/// object is the query, and `explainVerdict` takes the keys of the connection it describes.
package func parametersSchema(of call: ControlCall, descriptions: [String: String]) -> Data {
  let (properties, required): ([String: JSONSchema], [String]) =
    switch call {
    case .listRules: (RuleQuery.properties, [])
    case .listProposals: (ProposalQuery.properties, [])
    case .listAudit: (AuditQuery.properties, [])
    case .explainVerdict: (DescribedConnection.properties, [])
    default: ControlRequest.parameters(of: call)
    }
  let described = Dictionary(
    uniqueKeysWithValues: properties.map { name, schema in
      (name, descriptions[name].map(schema.described) ?? schema)
    })
  return JSONSchema.closedObject(described, required: required)
    .document(definingReferencedFrom: controlAPIDefinitions)
    .serialized
}

/// The JSON Schema of the answer to `call` as a JSON object, with the types it refers to under
/// `$defs`. Canonical bytes, like `controlAPISchema()`.
///
/// An answer that is an object, such as a rule or the outcome of a change, is that object. A list
/// is the response as it is on the wire, an object with the list under the key that names it, such
/// as `{"rules": […]}`.
package func answerSchema(of call: ControlCall) -> Data {
  let schema: JSONSchema =
    switch call {
    case .getStatus: FirewallStatus.jsonSchema
    case .getVersion: ServiceVersion.jsonSchema
    case .getCapabilities: ServiceCapabilities.jsonSchema
    case .listRules:
      list(of: Rule.self, under: .rules, "The rules that passed the query, oldest first.")
    case .getRule: Rule.jsonSchema
    case .addRule, .removeRule, .updateRule, .setMode, .pauseFilter, .resumeFilter, .setAgentAccess,
      .setAgentNarrowAllow:
      ChangeOutcome.jsonSchema
    case .listProposals:
      list(
        of: Proposal.self, under: .proposals, "The proposals that passed the query, oldest first.")
    case .getProposal: Proposal.jsonSchema
    case .approveProposal, .rejectProposal: ProposalResolution.jsonSchema
    case .exportRules: RulesExport.jsonSchema
    case .importRules: ImportOutcome.jsonSchema
    case .listAudit:
      list(
        of: AuditEntry.self, under: .audit,
        "The audit entries that passed the query, newest first, and what auditPage says about the "
          + "part of the log they come from.",
        beside: ["auditPage": .ref(AuditPage.self)])
    case .explainVerdict: VerdictExplanation.jsonSchema
    case .listAlerts:
      list(
        of: ConnectionAlert.self, under: .alerts,
        "The connection alerts the extension holds flows for, oldest first.")
    case .answerAlert: AlertOutcome.jsonSchema
    }
  return schema.document(definingReferencedFrom: controlAPIDefinitions).serialized
}

private func list(
  of type: any JSONSchemaDescribing.Type, under key: ControlResponse.CodingKeys,
  _ description: String, beside companions: [String: JSONSchema] = [:]
) -> JSONSchema {
  .openObject(
    companions.merging([key.rawValue: .array(of: .ref(type))]) { _, list in list },
    required: [key.rawValue]
  )
  .described(description)
}
