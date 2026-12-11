import ControlAPI
import Foundation
import TinyBouncerCore

/// The JSON Schema (draft 2020-12) of everything that crosses the Control API: a request envelope
/// or a response envelope, with every type they contain under `$defs`.
///
/// The bytes are canonical, so they are identical on every platform and can be committed and
/// compared. `Schemas/control-api.schema.json` holds the current output.
///
/// What flows toward the service is closed: its objects refuse keys they do not define. What flows
/// from it is open: its objects allow other keys, and where a newer service may send a value this
/// version does not know, any string (or, for a union, any value) is allowed too. A rule's
/// definition and lifetime are closed in both directions.
public func controlAPISchema() -> Data {
  JSONSchema.oneOf([.ref(RequestEnvelope.self), .ref(ResponseEnvelope.self)])
    .described(
      "Tiny Bouncer Control API version \(ControlAPI.apiVersion): a request envelope or a response envelope."
    )
    .document(defining: controlAPIDefinitions)
    .serialized
}

/// Every type with a definition in the Control API schema: what the documents of a single call's
/// parameters or answer pick their `$defs` from.
var controlAPIDefinitions: [any JSONSchemaDescribing.Type] {
  [
    RequestEnvelope.self, ControlRequest.self, ControlCall.self, RuleQuery.self, CallerRole.self,
    ResponseEnvelope.self, ControlResponse.self, ControlError.self, FirewallStatus.self,
    FilterState.self,
    OperationMode.self, AgentAccess.self, AgentNarrowAllow.self, ExtensionHealth.self,
    StoreIssue.self, AuditIssue.self,
    ServiceVersion.self,
    ServiceCapabilities.self,
    Rule.self, RuleDefinition.self, ProcessMatch.self, OwnerMatch.self, RemoteMatch.self,
    PortMatch.self,
    ProtocolMatch.self, DirectionMatch.self, RuleAction.self, RulePriority.self,
    RuleLifetime.self, RuleOrigin.self, ChangeOutcome.self, ChangeStatus.self,
    ChangeEffect.self, Proposal.self, ProposalStatus.self, PolicyChange.self,
    ProposalQuery.self, ProposalResolution.self, RuleUpdate.self, AuditQuery.self,
    AuditEntry.self, AuditAction.self, AuditReason.self, AuditResult.self, AuditActor.self,
    AuditPage.self,
    CallerIdentity.self, CallerIdentity.Kind.self, CallerIdentity.User.self,
    CallerIdentity.Code.self, CallerIdentity.Observed.self, CallerIdentity.Executable.self,
    ClaimedClient.self,
    DescribedConnection.self, NetworkProtocol.self, Direction.self, ProcessOwner.self,
    VerdictExplanation.self, ExplainedRule.self, Evaluation.Verdict.self, VerdictSource.self,
    PrecedenceStep.self, PolicySnapshot.InactiveReason.self,
    RulesExport.self, RulesFile.self, RulesFile.Entry.self, RulesFile.Lifetime.self,
    ImportOutcome.self, ConnectionAlert.self, AlertKind.self, AlertStatus.self, AlertOutcome.self,
    AnsweredAlert.self, AlertChoice.self, AlertVerdict.self, AlertServer.self, AlertPort.self,
    AlertDuration.self,
  ]
}

/// The JSON Schema (draft 2020-12) of a `.tinybouncer-rules` file, in canonical bytes like
/// `controlAPISchema()`. `Schemas/tinybouncer-rules.schema.json` holds the current output.
///
/// Every object in it is closed and every value listed: a reader refuses a whole file over
/// anything it does not know.
public func rulesFileSchema() -> Data {
  JSONSchema.ref(RulesFile.self)
    .described(
      "A Tiny Bouncer rules file, format version \(RulesFile.formatVersion): rule definitions to share and import."
    )
    .document(defining: [
      RulesFile.self, RulesFile.Entry.self, RulesFile.Lifetime.self, RuleDefinition.self,
      ProcessMatch.self, OwnerMatch.self, RemoteMatch.self, PortMatch.self, ProtocolMatch.self,
      DirectionMatch.self, RuleAction.self, RulePriority.self,
    ])
    .serialized
}

/// The JSON Schema of `FirewallStatus` as a document of its own, with the types it refers to under
/// `$defs`: the output schema of the MCP server's `get_status` tool. Canonical bytes, like
/// `controlAPISchema()`.
package func statusSchema() -> Data {
  answerSchema(of: .getStatus)
}

extension RequestEnvelope: JSONSchemaDescribing {
  static let definitionName = "RequestEnvelope"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "apiVersion": .constant(ControlAPI.apiVersion), "request": .ref(ControlRequest.self),
        "client": .ref(ClaimedClient.self),
      ],
      required: ["apiVersion", "request"]
    ).described(
      "A request on its way to the service, with what the client says it is: a claim the "
        + "service records and never acts on.")
  }
}

extension ControlRequest: JSONSchemaDescribing {
  static let definitionName = "Request"

  static var jsonSchema: JSONSchema {
    .oneOf(
      ControlCall.allCases.map { call in
        var (properties, required) = parameters(of: call)
        properties["call"] = .constant(call.rawValue)
        return .closedObject(properties, required: ["call"] + required)
      }
    ).described(
      "A call and its parameters. A request has no role: the service derives it from the caller.")
  }

  /// The parameters of `call`, as they sit next to `call` in a request, and the ones it requires.
  static func parameters(of call: ControlCall) -> (
    properties: [String: JSONSchema], required: [String]
  ) {
    switch call {
    case .getStatus, .getVersion, .getCapabilities, .exportRules:
      return ([:], [])
    case .listRules:
      return (["query": .ref(RuleQuery.self)], [])
    case .getRule, .getProposal, .approveProposal, .rejectProposal:
      return (["id": .uuid], ["id"])
    case .addRule:
      var properties = NewRule.schemaProperties(notes: .string(atMost: NewRule.maximumNotesLength))
      properties["rationale"] = .string(atMost: Proposal.maximumRationaleLength)
      properties["dryRun"] = .boolean
      return (properties, ["definition"])
    case .removeRule:
      return (
        [
          "id": .uuid, "ifRevision": .integer,
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["id", "ifRevision"]
      )
    case .updateRule:
      return (
        [
          "id": .uuid, "ifRevision": .integer, "set": .ref(RuleUpdate.self),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["id", "ifRevision", "set"]
      )
    case .listProposals:
      return (["query": .ref(ProposalQuery.self)], [])
    case .listAudit:
      return (["query": .ref(AuditQuery.self)], [])
    case .setMode:
      return (
        [
          "mode": .ref(OperationMode.self),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["mode"]
      )
    case .pauseFilter:
      return (
        [
          "minutes": .integer(from: 1, to: PolicyChange.maximumPauseMinutes),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["minutes"]
      )
    case .resumeFilter:
      return (
        ["rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean], []
      )
    case .setAgentAccess:
      return (
        [
          "agentAccess": .ref(AgentAccess.self),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["agentAccess"]
      )
    case .setAgentNarrowAllow:
      return (
        [
          "agentNarrowAllow": .ref(AgentNarrowAllow.self),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["agentNarrowAllow"]
      )
    case .explainVerdict:
      return (["connection": .ref(DescribedConnection.self)], ["connection"])
    case .importRules:
      return (
        [
          "file": .ref(RulesFile.self),
          "rationale": .string(atMost: Proposal.maximumRationaleLength), "dryRun": .boolean,
        ],
        ["file"]
      )
    case .listAlerts:
      return ([:], [])
    case .answerAlert:
      return (
        ["id": .uuid, "answer": .ref(AlertChoice.self), "presenceChecked": .boolean],
        ["id", "answer"]
      )
    }
  }
}

extension ControlCall: JSONSchemaDescribing {
  static let definitionName = "Call"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ControlCall.self).described("The name of a Control API call.")
  }
}

extension RuleQuery: JSONSchemaDescribing {
  static let definitionName = "RuleQuery"

  /// Every criterion, each of which may be left out.
  static let properties: [String: JSONSchema] = [
    "action": .ref(RuleAction.self),
    "origin": .ref(RuleOrigin.self),
    "enabled": .boolean,
  ]

  static var jsonSchema: JSONSchema {
    .closedObject(properties)
      .described("Only rules whose fields equal every criterion given; empty means all rules.")
  }
}

extension CallerRole: JSONSchemaDescribing {
  static let definitionName = "Role"

  static var jsonSchema: JSONSchema {
    .enumeration(of: CallerRole.self).described("Caller roles, from least to most powerful.")
  }
}

extension ResponseEnvelope: JSONSchemaDescribing {
  static let definitionName = "ResponseEnvelope"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .openObject(
        ["apiVersion": .constant(ControlAPI.apiVersion), "response": .ref(ControlResponse.self)],
        required: ["apiVersion", "response"]),
      .openObject(
        ["apiVersion": .constant(ControlAPI.apiVersion), "error": .ref(ControlError.self)],
        required: ["apiVersion", "error"]),
    ]).described("The service's answer: a response or an error.")
  }
}

extension ControlResponse: JSONSchemaDescribing {
  static let definitionName = "Response"

  static var jsonSchema: JSONSchema {
    .oneOf(
      CodingKeys.allCases.map { key in
        let value: JSONSchema =
          switch key {
          case .status: .ref(FirewallStatus.self)
          case .version: .ref(ServiceVersion.self)
          case .capabilities: .ref(ServiceCapabilities.self)
          case .rules: .array(of: .ref(Rule.self))
          case .rule: .ref(Rule.self)
          case .change: .ref(ChangeOutcome.self)
          case .proposals: .array(of: .ref(Proposal.self))
          case .proposal: .ref(Proposal.self)
          case .resolution: .ref(ProposalResolution.self)
          case .audit: .array(of: .ref(AuditEntry.self))
          case .explanation: .ref(VerdictExplanation.self)
          case .export: .ref(RulesExport.self)
          case .imported: .ref(ImportOutcome.self)
          case .alerts: .array(of: .ref(ConnectionAlert.self))
          case .answered: .ref(AlertOutcome.self)
          }
        var properties = [key.rawValue: value]
        if key == .audit { properties["auditPage"] = .ref(AuditPage.self) }
        return .openObject(properties, required: [key.rawValue])
      }
    ).described("The result of a request that succeeded, keyed by its kind.")
  }
}

extension ControlError: JSONSchemaDescribing {
  static let definitionName = "ControlError"

  static var jsonSchema: JSONSchema {
    .anyOf(
      Code.allCases.map { code in
        let (details, description): ([String: JSONSchema], String) =
          switch code {
          case .notPermitted:
            (
              ["requiredRole": .openEnumeration(CallerRole.self)],
              "The caller's role is below the role the call needs."
            )
          case .notFound:
            ([:], "The item the request names does not exist.")
          case .alreadyExists:
            (["ruleID": .uuid], "A rule with the same definition already exists.")
          case .revisionConflict:
            (
              ["current": .integer],
              "The rule changed since the caller saw it; current is its revision now."
            )
          case .tooManyProposals:
            ([:], "As many proposals as the service keeps are waiting for a person.")
          case .notPending:
            (
              ["status": .openEnumeration(ProposalStatus.self)],
              "The proposal was already approved, rejected or expired."
            )
          case .invalidRequest:
            (["reason": .string], "The request could not be read or its parameters make no sense.")
          case .unavailable:
            ([:], "The system extension is not running.")
          case .storeUnavailable:
            ([:], "The service is running but cannot save changes, so it made none.")
          case .unsupportedVersion:
            (
              ["requested": .integer, "supported": .array(of: .integer)],
              "The request was for an API version this service does not speak."
            )
          case .unsupportedCall:
            (
              ["call": .string],
              "The request names a call this service does not know, cut to 64 characters."
            )
          case .agentAccessOff:
            (
              [:],
              "A person turned agent access off, so the service answers no call from the MCP "
                + "server until a person turns it on."
            )
          case .rateLimited:
            (
              ["retryAt": .dateTime, "retryAfter": .integer],
              "The caller made as many writes as it may in a while and changed nothing; it may "
                + "write again at retryAt, retryAfter seconds from now."
            )
          }
        var properties = details
        properties["code"] = .constant(code.rawValue)
        return .openObject(properties, required: ["code"] + details.keys.sorted())
          .described(description)
      } + [
        .openObject(["code": .string], required: ["code"])
          .described(
            "An error a newer service may send, or one whose details a client cannot read; a "
              + "client reports it by its code.")
      ]
    ).described("Why a request was not carried out, with a stable machine-readable code.")
  }
}

extension FirewallStatus: JSONSchemaDescribing {
  static let definitionName = "Status"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "filter": .openUnion(FilterState.self),
        "mode": .openEnumeration(OperationMode.self),
        "activeProfile": .string,
        "extensionHealth": .openEnumeration(ExtensionHealth.self),
        "storeIssue": .openEnumeration(StoreIssue.self),
        "agentAccess": .openEnumeration(AgentAccess.self),
        "agentNarrowAllow": .openEnumeration(AgentNarrowAllow.self),
        "auditIssue": .openEnumeration(AuditIssue.self),
        "apiVersion": .integer,
        "productVersion": .string,
      ],
      required: ["filter", "mode", "extensionHealth", "apiVersion", "productVersion"]
    ).described("What the firewall is doing right now.")
  }
}

extension FilterState: JSONSchemaDescribing {
  static let definitionName = "FilterState"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .enumeration(["running", "off"]),
      .closedObject(["pausedUntil": .dateTime], required: ["pausedUntil"]),
    ]).described("Whether connections are being filtered.")
  }
}

extension OperationMode: JSONSchemaDescribing {
  static let definitionName = "OperationMode"

  static var jsonSchema: JSONSchema {
    .enumeration(of: OperationMode.self).described("What happens to a connection no rule covers.")
  }
}

extension AgentAccess: JSONSchemaDescribing {
  static let definitionName = "AgentAccess"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AgentAccess.self).described(
      "Whether the MCP server may use the Control API. Changes no verdict.")
  }
}

extension AgentNarrowAllow: JSONSchemaDescribing {
  static let definitionName = "AgentNarrowAllow"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AgentNarrowAllow.self).described(
      "Whether an agent may make a narrow allow rule without a person: one program, one host, "
        + "one port, at most an hour. Changes no verdict by itself.")
  }
}

extension StoreIssue: JSONSchemaDescribing {
  static let definitionName = "StoreIssue"

  static var jsonSchema: JSONSchema {
    .enumeration(of: StoreIssue.self)
      .described(
        "Why the service could not read its saved policy and runs degraded: no rules, alert mode, "
          + "every change refused.")
  }
}

extension ExtensionHealth: JSONSchemaDescribing {
  static let definitionName = "ExtensionHealth"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ExtensionHealth.self)
      .described("Whether the system extension that filters connections is working.")
  }
}

extension ServiceVersion: JSONSchemaDescribing {
  static let definitionName = "Version"

  static var jsonSchema: JSONSchema {
    .openObject(
      ["apiVersion": .integer, "productVersion": .string],
      required: ["apiVersion", "productVersion"]
    ).described("Which release of Tiny Bouncer and of the Control API the service is.")
  }
}

extension ServiceCapabilities: JSONSchemaDescribing {
  static let definitionName = "Capabilities"

  static var jsonSchema: JSONSchema {
    .openObject(["calls": .array(of: .openEnumeration(ControlCall.self))], required: ["calls"])
      .described("The calls this service supports; a client skips names it does not know.")
  }
}

extension Rule: JSONSchemaDescribing {
  static let definitionName = "Rule"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "id": .uuid,
        "revision": .integer,
        "definition": .ref(RuleDefinition.self),
        "lifetime": .ref(RuleLifetime.self),
        "profile": .string,
        "enabled": .boolean,
        "origin": .ref(RuleOrigin.self),
        "notes": .string,
        "createdBy": .string,
        "createdAt": .dateTime,
      ],
      required: [
        "id", "revision", "definition", "lifetime", "enabled", "origin", "notes", "createdBy",
        "createdAt",
      ]
    ).described(
      "The service's record of a firewall rule: its definition and what is kept about it. A "
        + "client ignores fields it does not know here, but not in the definition or lifetime.")
  }
}

extension RuleDefinition: JSONSchemaDescribing {
  static let definitionName = "RuleDefinition"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "process": .ref(ProcessMatch.self),
        "via": .ref(ProcessMatch.self),
        "owner": .ref(OwnerMatch.self),
        "remote": .ref(RemoteMatch.self),
        "ports": .ref(PortMatch.self),
        "protocol": .ref(ProtocolMatch.self),
        "direction": .ref(DirectionMatch.self),
        "action": .ref(RuleAction.self),
        "priority": .ref(RulePriority.self),
      ],
      required: [
        "process", "owner", "remote", "ports", "protocol", "direction", "action", "priority",
      ]
    ).described(
      "Which connections a rule covers and what happens to them. Closed in both directions: a "
        + "criterion or value a reader does not know makes the whole rule unreadable.")
  }
}

extension ProcessMatch: JSONSchemaDescribing {
  static let definitionName = "ProcessMatch"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .constant("any"),
      .closedObject(["codeID": .string(matching: CodeID.pattern)], required: ["codeID"])
        .described(
          "The code a process runs, by its code ID: EXAMPLE123/com.example.app (a ten-character "
            + "team id and a signing id), apple/com.apple.Safari (code Apple signs), or cdhash/ "
            + "and the 40 lowercase hexadecimal digits of ad-hoc signed code's hash."),
      .closedObject(["path": .string], required: ["path"]).described("An executable path."),
    ]).described("Which process a rule is about.")
  }
}

extension CodeID {
  /// The forms `CodeID.init(_:)` accepts, as a JSON Schema pattern. Signing ids are printable
  /// ASCII without space or `/`: `!` to `.` and `0` to `~`.
  static var pattern: String {
    "^(?:(?:[A-Z0-9]{\(teamIDLength)}|apple)/[!-.0-~]{1,\(maximumSigningIDLength)}"
      + "|cdhash/[0-9a-f]{\(CDHash.byteCount * 2)})$"
  }
}

extension OwnerMatch: JSONSchemaDescribing {
  static let definitionName = "OwnerMatch"

  static var jsonSchema: JSONSchema {
    .enumeration(of: OwnerMatch.self).described("Whose processes a rule covers.")
  }
}

extension RemoteMatch: JSONSchemaDescribing {
  static let definitionName = "RemoteMatch"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .enumeration(["any", "localNetwork"]),
      .closedObject(["host": .string], required: ["host"]).described("Exactly this hostname."),
      .closedObject(["domain": .string], required: ["domain"])
        .described("This domain and every subdomain of it."),
      .closedObject(["ip": .string], required: ["ip"])
        .described("An IP address or CIDR range, such as 192.0.2.0/24."),
    ]).described("The far end of a connection a rule covers.")
  }
}

extension PortMatch: JSONSchemaDescribing {
  static let definitionName = "PortMatch"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .constant("any"),
      .array(of: .string.described("A port or an inclusive range, such as 443 or 8000-8100."))
        .described("At least one port or port range."),
    ]).described("The remote ports a rule covers.")
  }
}

extension ProtocolMatch: JSONSchemaDescribing {
  static let definitionName = "ProtocolMatch"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ProtocolMatch.self).described("The IP protocol a rule covers.")
  }
}

extension DirectionMatch: JSONSchemaDescribing {
  static let definitionName = "DirectionMatch"

  static var jsonSchema: JSONSchema {
    .enumeration(of: DirectionMatch.self).described("Which way a rule applies.")
  }
}

extension RuleAction: JSONSchemaDescribing {
  static let definitionName = "RuleAction"

  static var jsonSchema: JSONSchema {
    .enumeration(of: RuleAction.self).described("What a rule does with a connection it matches.")
  }
}

extension RulePriority: JSONSchemaDescribing {
  static let definitionName = "RulePriority"

  static var jsonSchema: JSONSchema {
    .enumeration(of: RulePriority.self).described("A high rule beats every normal one.")
  }
}

extension RuleLifetime: JSONSchemaDescribing {
  static let definitionName = "RuleLifetime"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .enumeration(["untilQuit", "untilLogout", "forever"]),
      .closedObject(["until": .dateTime], required: ["until"]),
    ]).described("How long a rule lasts.")
  }
}

extension RulesFile: JSONSchemaDescribing {
  static let definitionName = "RulesFile"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "$schema": .string.described("Where this schema is published, for editors."),
        "format": .constant(RulesFile.format),
        "formatVersion": .constant(RulesFile.formatVersion),
        "rules": .array(of: .ref(RulesFile.Entry.self), atMost: RulesFile.maximumRules),
      ],
      required: ["format", "formatVersion", "rules"]
    ).described(
      "Rules to share and import. Every addition to the format raises formatVersion, and a reader "
        + "refuses the whole file over anything it does not know.")
  }
}

extension RulesExport: JSONSchemaDescribing {
  static let definitionName = "RulesExport"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "file": .ref(RulesFile.self), "leftOut": .array(of: .uuid),
        "builtInCount": .integer(from: 0, to: Int(Int32.max)),
      ],
      required: ["file", "leftOut"]
    ).described(
      "Every rule a rules file can hold, sorted by the JSON of each entry, and the ids of the "
        + "rules it cannot hold, oldest first: rules of one profile and rules that last until an "
        + "app quits or the user logs out. The built-in rules are in neither, and builtInCount "
        + "says how many were left out; an older service does not send it. The file is as "
        + "strict as any rules file.")
  }
}

extension RulesFile.Entry: JSONSchemaDescribing {
  static let definitionName = "RulesFileEntry"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "definition": .ref(RuleDefinition.self),
        "notes": .string,
        "enabled": .boolean,
        "lifetime": .ref(RulesFile.Lifetime.self),
      ],
      required: ["definition"]
    ).described(
      "One rule. Without notes, enabled or lifetime it has no notes, is enabled and lasts "
        + "forever. The importing service decides its id, origin, author, date and profile.")
  }
}

extension RulesFile.Lifetime: JSONSchemaDescribing {
  static let definitionName = "RulesFileLifetime"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .enumeration(["forever"]),
      .closedObject(["until": .dateTime], required: ["until"]),
    ]).described("How long an imported rule lasts.")
  }
}

extension RuleOrigin: JSONSchemaDescribing {
  static let definitionName = "RuleOrigin"

  static var jsonSchema: JSONSchema {
    .enumeration(of: RuleOrigin.self).described("Where a rule came from.")
  }
}

extension NewRule {
  /// The keys of a new rule, as a request and a change both carry them.
  static func schemaProperties(notes: JSONSchema) -> [String: JSONSchema] {
    Dictionary(
      uniqueKeysWithValues: CodingKeys.allCases.map { key in
        let value: JSONSchema =
          switch key {
          case .definition: .ref(RuleDefinition.self)
          case .lifetime: .ref(RuleLifetime.self)
          case .enabled: .boolean
          case .notes: notes
          }
        return (key.rawValue, value)
      })
  }
}

extension PolicyChange: JSONSchemaDescribing {
  static let definitionName = "PolicyChange"

  static var jsonSchema: JSONSchema {
    .oneOf(
      Kind.allCases.map { kind in
        var properties: [String: JSONSchema] = ["kind": .constant(kind.rawValue)]
        switch kind {
        case .addRule:
          properties.merge(NewRule.schemaProperties(notes: .string)) { $1 }
        case .removeRule:
          properties["id"] = .uuid
          properties["ifRevision"] = .integer
        case .updateRule:
          properties["id"] = .uuid
          properties["ifRevision"] = .integer
          properties["set"] = .ref(RuleUpdate.self)
        case .setMode:
          properties["mode"] = .ref(OperationMode.self)
        case .pauseFilter:
          properties["minutes"] = .integer(from: 1, to: PolicyChange.maximumPauseMinutes)
        case .resumeFilter:
          break
        case .setAgentAccess:
          properties["agentAccess"] = .ref(AgentAccess.self)
        case .setAgentNarrowAllow:
          properties["agentNarrowAllow"] = .ref(AgentNarrowAllow.self)
        }
        return .closedObject(properties, required: properties.keys.sorted())
      }
    ).described(
      "One change to the policy, every key written. Closed like a rule definition: a client reads "
        + "a change with a key or value it does not know as unknown, whole.")
  }
}

extension RuleUpdate: JSONSchemaDescribing {
  static let definitionName = "RuleUpdate"

  static var jsonSchema: JSONSchema {
    .closedObject(
      Dictionary(
        uniqueKeysWithValues: CodingKeys.allCases.map { key in
          let value: JSONSchema =
            switch key {
            case .definition: .ref(RuleDefinition.self)
            case .lifetime: .ref(RuleLifetime.self)
            case .enabled: .boolean
            case .notes: .string(atMost: NewRule.maximumNotesLength)
            }
          return (key.rawValue, value)
        })
    ).described(
      "What an update sets on a rule: only the keys given, and an empty one is refused; a "
        + "definition replaces the whole definition.")
  }
}

extension ChangeOutcome: JSONSchemaDescribing {
  static let definitionName = "ChangeOutcome"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "status": .openEnumeration(ChangeStatus.self),
        "effect": .openEnumeration(ChangeEffect.self),
        "rule": .ref(Rule.self),
        "mode": .openEnumeration(OperationMode.self),
        "filter": .openUnion(FilterState.self),
        "agentAccess": .openEnumeration(AgentAccess.self),
        "agentNarrowAllow": .openEnumeration(AgentNarrowAllow.self),
        "proposal": .ref(Proposal.self),
        "auditID": .uuid,
      ],
      required: ["status"]
    ).described(
      "What the service did with a requested change: the rule, the mode for a change of the "
        + "mode, the filter state for a pause or a resume, or agent access, when applied; the "
        + "proposal when proposed; the effect for a dry run.")
  }
}

extension ImportOutcome: JSONSchemaDescribing {
  static let definitionName = "ImportOutcome"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "status": .openEnumeration(ChangeStatus.self),
        "effect": .openEnumeration(ChangeEffect.self),
        "rules": .array(of: .ref(Rule.self)),
        "proposal": .ref(Proposal.self),
        "added": .integer,
        "skipped": .integer,
        "auditID": .uuid,
      ],
      required: ["status", "added", "skipped"]
    ).described(
      "What the service did with an import: the rules made when applied, the one proposal "
        + "holding them all when proposed, the effect for a dry run; how many rules it adds and "
        + "how many entries it skipped as there already.")
  }
}

extension ChangeStatus: JSONSchemaDescribing {
  static let definitionName = "ChangeStatus"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ChangeStatus.self)
      .described("Whether a change was made or filed as a proposal, or would be in a dry run.")
  }
}

extension ChangeEffect: JSONSchemaDescribing {
  static let definitionName = "ChangeEffect"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ChangeEffect.self).described(
      "Whether a change can only take traffic away or may let more through.")
  }
}

extension Proposal: JSONSchemaDescribing {
  static let definitionName = "Proposal"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "id": .uuid,
        "changes": .array(of: .openUnion(PolicyChange.self)),
        "rationale": .string,
        "requestedBy": .string,
        "status": .openEnumeration(ProposalStatus.self),
        "createdAt": .dateTime,
        "expiresAt": .dateTime,
        "resolvedBy": .string,
        "resolvedAt": .dateTime,
      ],
      required: [
        "id", "changes", "rationale", "requestedBy", "status", "createdAt", "expiresAt",
      ]
    ).described(
      "Changes that widen access, waiting for a person to approve or reject them, all together.")
  }
}

extension ProposalQuery: JSONSchemaDescribing {
  static let definitionName = "ProposalQuery"

  /// Every criterion, each of which may be left out.
  static let properties: [String: JSONSchema] = ["status": .ref(ProposalStatus.self)]

  static var jsonSchema: JSONSchema {
    .closedObject(properties)
      .described("Only proposals whose fields equal every criterion given; empty means all.")
  }
}

extension ProposalResolution: JSONSchemaDescribing {
  static let definitionName = "ProposalResolution"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "proposal": .ref(Proposal.self), "rules": .array(of: .ref(Rule.self)),
        "auditID": .uuid,
      ],
      required: ["proposal", "rules"]
    ).described(
      "A proposal after a person approved or rejected it, and the rule each rule change acted on.")
  }
}

extension AuditIssue: JSONSchemaDescribing {
  static let definitionName = "AuditIssue"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AuditIssue.self)
      .described(
        "What is wrong with the audit log while the rules are in force: unreadableEntries when "
          + "some entries cannot be read.")
  }
}

extension AuditPage: JSONSchemaDescribing {
  static let definitionName = "AuditPage"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "nextBefore": .uuid.described(
          "The id to send as before to read older entries; left out when there are none."),
        "unreadable": .integer.described(
          "How many entries in the part of the log the answer covers cannot be read; left out "
            + "when none."),
      ]
    ).described("What listAudit says about the part of the log its entries come from.")
  }
}

extension AuditQuery: JSONSchemaDescribing {
  static let definitionName = "AuditQuery"

  /// Every criterion, each of which may be left out.
  static let properties: [String: JSONSchema] = [
    "since": .dateTime, "actor": .string, "session": .uuid,
    "limit": .integer(from: 1, to: AuditQuery.maximumLimit), "before": .uuid,
  ]

  static var jsonSchema: JSONSchema {
    .closedObject(properties).described(
      "Only audit entries at or after since, by the caller whose verified name is actor and from "
        + "session, recorded before the entry before, newest first, at most limit of them: "
        + "\(AuditQuery.defaultLimit) unless given, from 1 to \(AuditQuery.maximumLimit).")
  }
}

extension AuditEntry: JSONSchemaDescribing {
  static let definitionName = "AuditEntry"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "id": .uuid,
        "at": .dateTime,
        "actor": .ref(AuditActor.self),
        "action": .openEnumeration(AuditAction.self),
        "result": .openEnumeration(AuditResult.self),
        "ruleID": .uuid,
        "proposalID": .uuid,
        "before": .ref(Rule.self),
        "after": .ref(Rule.self),
        "beforeMode": .openEnumeration(OperationMode.self),
        "afterMode": .openEnumeration(OperationMode.self),
        "beforeFilter": .openUnion(FilterState.self),
        "afterFilter": .openUnion(FilterState.self),
        "beforeAgentAccess": .openEnumeration(AgentAccess.self),
        "afterAgentAccess": .openEnumeration(AgentAccess.self),
        "beforeAgentNarrowAllow": .openEnumeration(AgentNarrowAllow.self),
        "afterAgentNarrowAllow": .openEnumeration(AgentNarrowAllow.self),
        "reason": .openEnumeration(AuditReason.self),
        "added": .integer,
        "skipped": .integer,
        "answered": .ref(AnsweredAlert.self),
      ],
      required: ["id", "at", "actor", "action", "result"]
    ).described(
      "One write the service recorded: who did what and what came of it, with the rule before "
        + "and after where a rule changed, the mode before and after where the mode changed, or "
        + "the filter state before and after where a pause began or ended, agent access before "
        + "and after where it was turned on or off; for an import, how many rules it added and "
        + "how many entries it skipped; for an answered alert, the alert and the choice.")
  }
}

extension AuditActor: JSONSchemaDescribing {
  static let definitionName = "AuditActor"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "identity": .ref(CallerIdentity.self),
        "role": .openEnumeration(CallerRole.self),
        "claimedClient": .openObject(
          ["name": .string, "version": .string], required: ["name", "version"]
        ).described("What the client said it is. Untrusted: nothing checked it."),
      ],
      required: ["identity"]
    ).described(
      "Who made a recorded write: the identity the host verified and observed, the role it "
        + "decided, and apart from them what the client claimed. No role for what the service "
        + "did on its own.")
  }
}

extension CallerIdentity: JSONSchemaDescribing {
  static let definitionName = "CallerIdentity"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "kind": .openEnumeration(CallerIdentity.Kind.self),
        "name": .string,
        "session": .uuid,
        "user": .ref(CallerIdentity.User.self),
        "code": .ref(CallerIdentity.Code.self),
        "observed": .ref(CallerIdentity.Observed.self),
      ],
      required: ["kind", "name", "session"]
    ).described(
      "The caller as the host saw it, never as the request said. Verified: kind, name, session, "
        + "and user and code when the host validated them. Observed, best effort and not "
        + "evidence: everything under observed.")
  }
}

extension CallerIdentity.Kind: JSONSchemaDescribing {
  static let definitionName = "CallerKind"

  static var jsonSchema: JSONSchema {
    .enumeration(of: CallerIdentity.Kind.self).described(
      "Which kind of client called, or the service itself.")
  }
}

extension CallerIdentity.User: JSONSchemaDescribing {
  static let definitionName = "CallerUser"

  static var jsonSchema: JSONSchema {
    .openObject(["id": .integer, "name": .string], required: ["id", "name"])
      .described("The user account the calling process runs as.")
  }
}

extension CallerIdentity.Code: JSONSchemaDescribing {
  static let definitionName = "CallerCode"

  static var jsonSchema: JSONSchema {
    .openObject([
      "codeID": .string, "signingID": .string, "teamID": .string, "cdhash": .string,
    ]).described("Verified: the code signature of the calling process, as the host validated it.")
  }
}

extension CallerIdentity.Observed: JSONSchemaDescribing {
  static let definitionName = "CallerObserved"

  static var jsonSchema: JSONSchema {
    .openObject([
      "path": .string, "pid": .integer,
      "launchedBy": .array(of: .ref(CallerIdentity.Executable.self)), "terminal": .boolean,
    ]).described(
      "Observed, best effort: what the host saw of the calling process and cannot prove. "
        + "launchedBy is nearest first; terminal means it has a controlling terminal, which does "
        + "not prove a person is present.")
  }
}

extension CallerIdentity.Executable: JSONSchemaDescribing {
  static let definitionName = "CallerExecutable"

  static var jsonSchema: JSONSchema {
    .openObject(["codeID": .string, "path": .string], required: ["path"])
      .described("Observed: a program that started the caller, code-signing identity and path.")
  }
}

extension ClaimedClient: JSONSchemaDescribing {
  static let definitionName = "ClaimedClient"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "name": .string(atMost: ClaimedClient.maximumLength),
        "version": .string(atMost: ClaimedClient.maximumLength),
      ],
      required: ["name", "version"]
    ).described(
      "What a client says it is, such as the name and version an agent's harness gave. "
        + "Untrusted: the service records it and decides nothing by it.")
  }
}

extension AuditAction: JSONSchemaDescribing {
  static let definitionName = "AuditAction"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AuditAction.self).described("What a recorded write was.")
  }
}

extension AuditReason: JSONSchemaDescribing {
  static let definitionName = "AuditReason"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AuditReason.self).described(
      "Why the write gate let a change be made, besides the caller's role.")
  }
}

extension AuditResult: JSONSchemaDescribing {
  static let definitionName = "AuditResult"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AuditResult.self).described("What came of a recorded write.")
  }
}

extension ProposalStatus: JSONSchemaDescribing {
  static let definitionName = "ProposalStatus"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ProposalStatus.self).described("Where a proposal stands.")
  }
}

extension ConnectionAlert: JSONSchemaDescribing {
  static let definitionName = "ConnectionAlert"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "id": .uuid,
        "kind": .openEnumeration(AlertKind.self),
        "status": .openEnumeration(AlertStatus.self),
        "openedAt": .dateTime,
        "codeID": .string,
        "path": .string,
        "hostname": .string,
        "address": .string,
        "port": .integer(from: 0, to: 65535),
        "protocol": .ref(NetworkProtocol.self),
        "direction": .ref(Direction.self),
        "owner": .ref(ProcessOwner.self),
        "places": .integer,
        "waiting": .integer,
        "missedFlows": .integer,
        "issues": .array(of: .string),
      ],
      required: [
        "id", "kind", "status", "openedAt", "protocol", "direction", "owner", "places", "waiting",
        "missedFlows",
      ]
    ).described(
      "A connection nobody has a rule for, which the extension holds flows for until a person "
        + "answers. The text in it comes from the program that asked: escape it before showing it.")
  }
}

extension AlertKind: JSONSchemaDescribing {
  static let definitionName = "AlertKind"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AlertKind.self).described(
      "single: one program, place, port and protocol. summary: a program that reached more places "
        + "than it may ask about one by one.")
  }
}

extension AlertStatus: JSONSchemaDescribing {
  static let definitionName = "AlertStatus"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AlertStatus.self).described(
      "open: flows wait for the answer. missed: nobody answered in time and the flows were let "
        + "through.")
  }
}

extension AlertOutcome: JSONSchemaDescribing {
  static let definitionName = "AlertOutcome"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "alertID": .uuid, "verdict": .ref(AlertVerdict.self), "rule": .ref(Rule.self),
        "outrankedBy": .uuid, "auditID": .uuid,
      ],
      required: ["alertID", "verdict", "auditID"]
    ).described(
      "What answering an alert did: the verdict the held flows get, and the rule made, if any. "
        + "outrankedBy names the rule that decides the connection now when another outranks the "
        + "new one.")
  }
}

extension AnsweredAlert: JSONSchemaDescribing {
  static let definitionName = "AnsweredAlert"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "alert": .ref(ConnectionAlert.self), "choice": .ref(AlertChoice.self),
        "presenceChecked": .boolean,
      ],
      required: ["alert", "choice", "presenceChecked"]
    ).described(
      "An answered alert as the audit log keeps it. presenceChecked is what the client claimed: "
        + "the service records it and never checks it.")
  }
}

extension AlertChoice: JSONSchemaDescribing {
  static let definitionName = "AlertChoice"

  static var jsonSchema: JSONSchema {
    .closedObject(
      [
        "verdict": .ref(AlertVerdict.self), "server": .ref(AlertServer.self),
        "port": .ref(AlertPort.self), "duration": .ref(AlertDuration.self),
      ],
      required: ["verdict", "server", "port", "duration"]
    ).described(
      "A person's answer to an alert as a choice, never a rule: the service builds the rule "
        + "from the alert's own facts.")
  }
}

extension AlertVerdict: JSONSchemaDescribing {
  static let definitionName = "AlertVerdict"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AlertVerdict.self).described("Whether the connection is let through.")
  }
}

extension AlertServer: JSONSchemaDescribing {
  static let definitionName = "AlertServer"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AlertServer.self).described(
      "How much of the far end the answer covers: the host, the name's registrable domain and its "
        + "subdomains, or any server.")
  }
}

extension AlertPort: JSONSchemaDescribing {
  static let definitionName = "AlertPort"

  static var jsonSchema: JSONSchema {
    .enumeration(of: AlertPort.self).described("The alert's port, or any port.")
  }
}

extension AlertDuration: JSONSchemaDescribing {
  static let definitionName = "AlertDuration"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .enumeration(["once", "untilQuit", "untilLogout", "always"]),
      .closedObject(
        ["hours": .integer(from: 1, to: AlertDuration.maximumHours)], required: ["hours"]),
    ]).described(
      "How long the answer lasts: once makes no rule; hours, until the program quits, until the "
        + "person logs out, or always make one.")
  }
}
