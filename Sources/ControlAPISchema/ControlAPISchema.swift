import ControlAPI
import Foundation
import TinyBouncerCore

/// The JSON Schema (draft 2020-12) of everything that crosses the Control API: a request envelope
/// or a response envelope, with every type they contain under `$defs`.
///
/// The bytes are canonical, so they are identical on every platform and can be committed and
/// compared. `Schemas/control-api.schema.json` holds the current output.
public func controlAPISchema() -> Data {
  JSONSchema.oneOf([.ref(RequestEnvelope.self), .ref(ResponseEnvelope.self)])
    .described(
      "Tiny Bouncer Control API version \(ControlAPI.apiVersion): a request envelope or a response envelope."
    )
    .document(defining: [
      RequestEnvelope.self, ControlRequest.self, ControlCall.self, RuleQuery.self, CallerRole.self,
      ResponseEnvelope.self, ControlResponse.self, ControlError.self, FirewallStatus.self,
      FilterState.self,
      OperationMode.self, ExtensionHealth.self, ServiceVersion.self, ServiceCapabilities.self,
      Rule.self, RuleDefinition.self, ProcessMatch.self, OwnerMatch.self, RemoteMatch.self,
      PortMatch.self,
      ProtocolMatch.self, DirectionMatch.self, RuleAction.self, RulePriority.self,
      RuleLifetime.self, RuleOrigin.self,
    ])
    .serialized
}

/// The JSON Schema of `FirewallStatus` as a document of its own, with the types it refers to under
/// `$defs`: the output schema of the MCP server's `get_status` tool. Canonical bytes, like
/// `controlAPISchema()`.
package func statusSchema() -> Data {
  FirewallStatus.jsonSchema
    .document(defining: [FilterState.self, OperationMode.self, ExtensionHealth.self])
    .serialized
}

extension RequestEnvelope: JSONSchemaDescribing {
  static let definitionName = "RequestEnvelope"

  static var jsonSchema: JSONSchema {
    .object(
      ["apiVersion": .constant(ControlAPI.apiVersion), "request": .ref(ControlRequest.self)],
      required: ["apiVersion", "request"]
    ).described("A request on its way to the service.")
  }
}

extension ControlRequest: JSONSchemaDescribing {
  static let definitionName = "Request"

  static var jsonSchema: JSONSchema {
    .oneOf(
      ControlCall.allCases.map { call in
        var properties: [String: JSONSchema] = ["call": .constant(call.rawValue)]
        var required = ["call"]
        switch call {
        case .getStatus, .getVersion, .getCapabilities:
          break
        case .listRules:
          properties["query"] = .ref(RuleQuery.self)
        case .getRule:
          properties["id"] = .uuid
          required.append("id")
        }
        return .object(properties, required: required)
      }
    ).described(
      "A call and its parameters. A request has no role: the service derives it from the caller.")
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

  static var jsonSchema: JSONSchema {
    .object([
      "action": .ref(RuleAction.self),
      "origin": .ref(RuleOrigin.self),
      "enabled": .boolean,
      "approved": .boolean,
    ]).described("Only rules whose fields equal every criterion given; empty means all rules.")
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
      .object(
        ["apiVersion": .constant(ControlAPI.apiVersion), "response": .ref(ControlResponse.self)],
        required: ["apiVersion", "response"]),
      .object(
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
          }
        return .object([key.rawValue: value], required: [key.rawValue])
      }
    ).described("The result of a request that succeeded, keyed by its kind.")
  }
}

extension ControlError: JSONSchemaDescribing {
  static let definitionName = "ControlError"

  static var jsonSchema: JSONSchema {
    .oneOf(
      Code.allCases.map { code in
        let (details, description): ([String: JSONSchema], String) =
          switch code {
          case .notPermitted:
            (
              ["requiredRole": .ref(CallerRole.self)],
              "The caller's role is below the role the call needs."
            )
          case .needsApproval:
            (["proposalID": .uuid], "The change was filed as a proposal for a person to approve.")
          case .notFound:
            ([:], "The item the request names does not exist.")
          case .invalidRequest:
            (["reason": .string], "The request could not be read or its parameters make no sense.")
          case .unavailable:
            ([:], "The system extension is not running.")
          case .unsupportedVersion:
            (
              ["requested": .integer],
              "The request was for an API version this service does not speak."
            )
          }
        var properties = details
        properties["code"] = .constant(code.rawValue)
        return .object(properties, required: ["code"] + details.keys.sorted())
          .described(description)
      }
    ).described("Why a request was not carried out, with a stable machine-readable code.")
  }
}

extension FirewallStatus: JSONSchemaDescribing {
  static let definitionName = "Status"

  static var jsonSchema: JSONSchema {
    .object(
      [
        "filter": .ref(FilterState.self),
        "mode": .ref(OperationMode.self),
        "activeProfile": .string,
        "extensionHealth": .ref(ExtensionHealth.self),
        "apiVersion": .constant(ControlAPI.apiVersion),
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
      .object(["pausedUntil": .dateTime], required: ["pausedUntil"]),
    ]).described("Whether connections are being filtered.")
  }
}

extension OperationMode: JSONSchemaDescribing {
  static let definitionName = "OperationMode"

  static var jsonSchema: JSONSchema {
    .enumeration(of: OperationMode.self).described("What happens to a connection no rule covers.")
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
    .object(
      ["apiVersion": .constant(ControlAPI.apiVersion), "productVersion": .string],
      required: ["apiVersion", "productVersion"]
    ).described("Which release of Tiny Bouncer and of the Control API the service is.")
  }
}

extension ServiceCapabilities: JSONSchemaDescribing {
  static let definitionName = "Capabilities"

  static var jsonSchema: JSONSchema {
    .object(["calls": .array(of: .ref(ControlCall.self))], required: ["calls"])
      .described("The calls this service supports.")
  }
}

extension Rule: JSONSchemaDescribing {
  static let definitionName = "Rule"

  static var jsonSchema: JSONSchema {
    .object(
      [
        "id": .uuid,
        "revision": .integer,
        "definition": .ref(RuleDefinition.self),
        "lifetime": .ref(RuleLifetime.self),
        "profile": .string,
        "enabled": .boolean,
        "approved": .boolean,
        "origin": .ref(RuleOrigin.self),
        "notes": .string,
        "createdBy": .string,
        "createdAt": .dateTime,
      ],
      required: [
        "id", "revision", "definition", "lifetime", "enabled", "approved", "origin", "notes",
        "createdBy", "createdAt",
      ]
    ).described(
      "The service's record of a firewall rule: its definition and what is kept about it.")
  }
}

extension RuleDefinition: JSONSchemaDescribing {
  static let definitionName = "RuleDefinition"

  static var jsonSchema: JSONSchema {
    .object(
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
    ).described("Which connections a rule covers and what happens to them.")
  }
}

extension ProcessMatch: JSONSchemaDescribing {
  static let definitionName = "ProcessMatch"

  static var jsonSchema: JSONSchema {
    .oneOf([
      .constant("any"),
      .object(["codeID": .string], required: ["codeID"])
        .described("A code-signing identity: TEAMID/com.example.app."),
      .object(["path": .string], required: ["path"]).described("An executable path."),
    ]).described("Which process a rule is about.")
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
      .object(["host": .string], required: ["host"]).described("Exactly this hostname."),
      .object(["domain": .string], required: ["domain"])
        .described("This domain and every subdomain of it."),
      .object(["ip": .string], required: ["ip"])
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
      .enumeration(["once", "untilQuit", "untilLogout", "forever"]),
      .object(["until": .dateTime], required: ["until"]),
    ]).described("How long a rule lasts.")
  }
}

extension RuleOrigin: JSONSchemaDescribing {
  static let definitionName = "RuleOrigin"

  static var jsonSchema: JSONSchema {
    .enumeration(of: RuleOrigin.self).described("Where a rule came from.")
  }
}
