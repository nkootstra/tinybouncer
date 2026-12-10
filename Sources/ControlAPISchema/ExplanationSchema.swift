import ControlAPI
import Foundation
import TinyBouncerCore

// The definitions `explainVerdict` adds: the connection a caller describes, and the explanation
// the service answers with.

extension DescribedConnection: JSONSchemaDescribing {
  static let definitionName = "DescribedConnection"

  /// Every key, each of which may be left out.
  static let properties: [String: JSONSchema] = [
    "codeID": .string(matching: CodeID.pattern).described(
      "The app's code ID: EXAMPLE123/com.example.app, apple/com.apple.Safari or cdhash/ and 40 "
        + "lowercase hexadecimal digits."),
    "path": .string(atMost: maximumProcessLength).described("The app's executable path."),
    "hostname": .string(atMost: maximumHostnameLength)
      .described("The hostname the app asks for, such as api.example.com."),
    "address": .string.described("The IP address of the far end, such as 192.0.2.7."),
    "port": .integer(from: 0, to: Int(UInt16.max))
      .described("The service port; required for tcp and udp, refused for icmp."),
    "protocol": .ref(NetworkProtocol.self),
    "direction": .ref(Direction.self),
    "owner": .ref(ProcessOwner.self),
  ]

  static var jsonSchema: JSONSchema {
    .closedObject(properties).described(
      "A connection to explain the verdict for, which need not exist. It names a hostname, an "
        + "address or both; protocol, direction and owner default to tcp, outgoing and me. A "
        + "rule about a code ID does not cover a connection described only by its path, nor the "
        + "reverse.")
  }
}

extension NetworkProtocol: JSONSchemaDescribing {
  static let definitionName = "NetworkProtocol"

  static var jsonSchema: JSONSchema {
    .enumeration(of: NetworkProtocol.self).described("The IP protocol of a connection.")
  }
}

extension Direction: JSONSchemaDescribing {
  static let definitionName = "Direction"

  static var jsonSchema: JSONSchema {
    .enumeration(of: Direction.self)
      .described("Whether this Mac opens the connection (outgoing) or accepts it (incoming).")
  }
}

extension ProcessOwner: JSONSchemaDescribing {
  static let definitionName = "ProcessOwner"

  static var jsonSchema: JSONSchema {
    .enumeration(of: ProcessOwner.self)
      .described("Whose process it is: the logged-in user's, the system's or another user's.")
  }
}

extension VerdictExplanation: JSONSchemaDescribing {
  static let definitionName = "VerdictExplanation"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "verdict": .openEnumeration(Evaluation.Verdict.self),
        "decidedBy": .openEnumeration(VerdictSource.self),
        "rule": .ref(ExplainedRule.self),
        "mode": .openEnumeration(OperationMode.self),
        "filter": .openUnion(FilterState.self),
        "outranked": .array(of: .ref(ExplainedRule.self)),
        "inactive": .array(of: .ref(ExplainedRule.self)),
        "storeIssue": .openEnumeration(StoreIssue.self),
      ],
      required: ["verdict", "decidedBy", "mode", "filter", "outranked", "inactive"]
    ).described(
      "The verdict the firewall would give the connection now and what decided it: the rule, "
        + "when decidedBy is rule; the mode; or the filter being off or paused. outranked lists "
        + "the other rules in force that cover the connection, best first, and inactive those "
        + "that would but are disabled, in another profile or expired; both are empty while the "
        + "filter is off or paused. storeIssue is there when the service runs degraded.")
  }
}

extension ExplainedRule: JSONSchemaDescribing {
  static let definitionName = "ExplainedRule"

  static var jsonSchema: JSONSchema {
    .openObject(
      [
        "id": .uuid,
        "revision": .integer,
        "action": .ref(RuleAction.self),
        "lostOn": .openEnumeration(PrecedenceStep.self),
        "inactiveBecause": .openEnumeration(PolicySnapshot.InactiveReason.self),
      ],
      required: ["id", "revision", "action"]
    ).described(
      "A rule in an explanation. lostOn, for an outranked rule, is the first precedence step on "
        + "which the deciding rule beats it; inactiveBecause, for a rule not in force, says why.")
  }
}

extension Evaluation.Verdict: JSONSchemaDescribing {
  static let definitionName = "Verdict"

  static var jsonSchema: JSONSchema {
    .enumeration(of: Evaluation.Verdict.self).described("What happens to a connection.")
  }
}

extension VerdictSource: JSONSchemaDescribing {
  static let definitionName = "VerdictSource"

  static var jsonSchema: JSONSchema {
    .enumeration(of: VerdictSource.self)
      .described("What decided a verdict: a rule, the mode, or the filter being off or paused.")
  }
}

extension PrecedenceStep: JSONSchemaDescribing {
  static let definitionName = "PrecedenceStep"

  static var jsonSchema: JSONSchema {
    .enumeration(of: PrecedenceStep.self).described(
      "The steps that rank two rules covering the same connection, in the order they are "
        + "compared; the first on which they differ decides.")
  }
}

extension PolicySnapshot.InactiveReason: JSONSchemaDescribing {
  static let definitionName = "InactiveReason"

  static var jsonSchema: JSONSchema {
    .enumeration(of: PolicySnapshot.InactiveReason.self)
      .described("Why a rule takes no part in deciding: disabled, another profile or expired.")
  }
}
