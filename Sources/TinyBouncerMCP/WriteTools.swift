import ControlAPI
import Foundation
import TinyBouncerClient

// The tools that change rules. Each goes through the service's write gate, which applies a change
// that can only take traffic away and files anything else as a proposal for a person. There is
// deliberately no tool to approve or reject a proposal: that is the person's decision the gate
// waits for, and an agent that could make it would widen access on its own.

extension ToolDefinition.Annotations {
  /// A tool that changes the policy. Not idempotent: calling it again with the same arguments
  /// files another proposal, or records another audit entry, even where the rules end up the same.
  static func write(destructive: Bool) -> Self {
    Self(readOnly: false, destructive: destructive, idempotent: false, openWorld: false)
  }
}

extension ToolDefinition {
  /// What every write tool's description says after the changes it applies at once.
  private static let writeGate = """
    is filed as a proposal that a person must approve in Tiny Bouncer, and the result has \
    status proposed and the proposal's id. That is a success, not an error: tell the user to \
    review the proposal, and do not retry or try another way to get the change made. rationale \
    is shown to that person as your own words. With dryRun true nothing changes and the result \
    says which of the two would happen.
    """

  /// The parameters every write tool shares.
  private static let writeParameters = [
    "rationale": """
    Why you ask for the change, in your own words, at most 500 characters. A person deciding \
    on a proposal reads it.
    """,
    "dryRun": """
    If true, nothing changes: the result says whether the change would be applied at once or \
    filed as a proposal. False unless given.
    """,
  ]

  /// Wraps `addRule`.
  static let addRule = ToolDefinition(
    name: "add_rule", call: .addRule,
    description: """
      Add a firewall rule. A deny rule can only take traffic away, so it is applied at once. Any \
      other rule \(writeGate) Calls the Control API's addRule.
      """,
    annotations: .write(destructive: false),
    parameters: writeParameters.merging([
      "definition": "Which connections the rule covers and what it does with them.",
      "lifetime": "How long the rule lasts; forever unless given.",
      "enabled": "Whether the rule is switched on; true unless given.",
      "notes": "A note for people who read the rule, at most 1000 characters.",
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard case .addRule(let rule, let rationale, let dryRun) = try arguments.request(.addRule)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.addRule(rule, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .add))
  }

  /// Wraps `removeRule`.
  static let removeRule = ToolDefinition(
    name: "remove_rule", call: .removeRule,
    description: """
      Remove a rule by its id, at the revision you last read. Removing an allow rule can only \
      take traffic away, so it is applied at once. Removing any other rule \(writeGate) Calls the \
      Control API's removeRule.
      """,
    annotations: .write(destructive: true),
    parameters: writeParameters.merging([
      "id": "The rule's id, as list_rules shows it.",
      "ifRevision": """
      The rule's revision as you last read it. If the rule changed since, nothing happens and \
      the error revisionConflict gives its current revision.
      """,
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard
      case .removeRule(let id, let ifRevision, let rationale, let dryRun) =
        try arguments.request(.removeRule)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.removeRule(
      id: id, ifRevision: ifRevision, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .remove))
  }

  /// Wraps `updateRule`.
  static let updateRule = ToolDefinition(
    name: "update_rule", call: .updateRule,
    description: """
      Change a rule by its id, at the revision you last read: set gives the fields to replace. \
      An update that changes exactly one thing, and that thing is disabling an allow rule, \
      enabling a deny rule or turning a rule into a deny rule, can only take traffic away, so it \
      is applied at once. Any other update \(writeGate) Calls the Control API's updateRule.
      """,
    annotations: .write(destructive: true),
    parameters: writeParameters.merging([
      "id": "The rule's id, as list_rules shows it.",
      "ifRevision": """
      The rule's revision as you last read it. If the rule changed since, nothing happens and \
      the error revisionConflict gives its current revision.
      """,
      "set": """
      The fields to replace, and only those: definition, which replaces the whole definition, \
      lifetime, enabled or notes.
      """,
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard
      case .updateRule(let id, let ifRevision, let set, let rationale, let dryRun) =
        try arguments.request(.updateRule)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.updateRule(
      id: id, ifRevision: ifRevision, set: set, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .update))
  }
}
