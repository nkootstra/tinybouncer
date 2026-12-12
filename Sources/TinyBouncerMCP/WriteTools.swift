import ControlAPI
import Foundation
import TinyBouncerClient

// The tools that change rules, the mode and the filter. Each goes through the service's write
// gate, which applies a change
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

  /// What an agent needs to know of the person's setting for narrow allows, which `get_status`
  /// reports.
  private static let narrowAllow = """
    An allow rule is applied at once too, but only while the person has turned on narrow allows \
    by agents (get_status shows whether, as agentNarrowAllow) and the rule is narrow: action \
    allow, normal priority, process one program by code ID (not any, not a path), no via, owner \
    me or system, direction outgoing, remote one exact host or one address (not any, not a \
    domain, not a range), exactly one port, protocol tcp or udp, and a lifetime of until a time \
    at most one hour from now, and no enabled deny or ask rule may cover that connection. The \
    result then says Applied at once, as a narrow allow, and the person can see it in Tiny Bouncer and undo it. \
    If narrow allows are off or the allow is not narrow, it is filed as a proposal as below.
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
      Add a firewall rule. A deny rule can only take traffic away, so it is applied at once. \
      \(narrowAllow) Any other rule \(writeGate) Calls the Control API's addRule.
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

  /// Wraps `importRules`.
  static let importRules = ToolDefinition(
    name: "import_rules", call: .importRules,
    description: """
      Import a rules file, such as the file export_rules returns: add each of its rules that is \
      not there already, as one change. An entry with the definition, lifetime and enabled \
      state of an existing rule is skipped and counted; one with the definition of an existing \
      rule but another lifetime or enabled state refuses the whole import with alreadyExists, \
      and nothing is ever changed or removed. When every new rule is a deny rule, the import \
      only takes traffic away and all of them are applied at once. Otherwise the whole import \
      \(writeGate) A file with nothing new, or one that would take the firewall past 10,000 \
      rules, is refused with invalidRequest. The request the import makes, the file with the call around it, may be at most 64 KiB; a \
      larger file is refused whole with invalidRequest, so import it in parts. \
      Calls the Control API's importRules.
      """,
    annotations: .write(destructive: false),
    parameters: writeParameters.merging([
      "file": """
      The rules file: format "tinybouncer-rules", formatVersion 1 and rules, each with a \
      definition and optionally lifetime, enabled and notes. It is read strictly: anything this \
      version does not know refuses the whole file.
      """
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard
      case .importRules(let file, let rationale, let dryRun) = try arguments.request(
        .importRules)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.importRules(file, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome))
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
      is applied at once. Updating a rule you added yourself so that it is still a narrow allow, as \
      add_rule describes, is applied at once too while the person allows narrow allows by agents. \
      Any other update \(writeGate) Calls the Control API's updateRule.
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

  /// Wraps `setMode`.
  static let setMode = ToolDefinition(
    name: "set_mode", call: .setMode,
    description: """
      Set the firewall's mode, which decides every connection no rule covers, and outside alert \
      every one an ask rule covers: silentDeny denies it, alert asks a person, alertOnRisk asks a \
      person only when the program is risky (unsigned, ad-hoc or not vouched for) and allows it \
      otherwise, silentAllow allows it. A move toward silentDeny (silentAllow to alertOnRisk, \
      alert or silentDeny, alertOnRisk to alert or silentDeny, alert to silentDeny) can \
      only take traffic away, so it is applied at once. Any other move \(writeGate) Setting the \
      mode the firewall is in already is refused with invalidRequest. Calls the Control API's \
      setMode.
      """,
    annotations: .write(destructive: true),
    parameters: writeParameters.merging([
      "mode":
        "The mode to set: silentDeny, alert, alertOnRisk or silentAllow. get_status shows the current one."
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard case .setMode(let mode, let rationale, let dryRun) = try arguments.request(.setMode)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.setMode(mode, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .setMode))
  }

  /// Wraps `pauseFilter`.
  static let pauseFilter = ToolDefinition(
    name: "pause_filter", call: .pauseFilter,
    description: """
      Pause filtering for 1 to 1440 minutes: while paused, every connection is allowed, and \
      filtering resumes by itself when the time is up. A pause always lets more traffic through, \
      so it is never applied at once from this server: it is filed as a proposal that a person \
      must approve in Tiny Bouncer, and the result has status proposed and the proposal's id. \
      That is a success, not an error: tell the user to review the proposal, and do not retry or \
      try another way to get the change made. rationale is shown to that person as your own \
      words. The pause starts when a person approves it. Pausing a paused filter sets a new end. \
      With dryRun true nothing changes and the result says the pause would be filed as a \
      proposal. There is no tool to turn the filter off. Calls the Control API's pauseFilter.
      """,
    annotations: .write(destructive: true),
    parameters: writeParameters.merging([
      "minutes": "How long to pause, from 1 to 1440 (a day), counted from when the pause starts.",
      "dryRun": """
      If true, nothing changes: the result says the pause would be filed as a proposal, or the \
      error says why it cannot be. False unless given.
      """,
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard
      case .pauseFilter(let minutes, let rationale, let dryRun) = try arguments.request(
        .pauseFilter)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.pauseFilter(
      minutes: minutes, rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .pauseFilter))
  }

  /// Wraps `resumeFilter`.
  static let resumeFilter = ToolDefinition(
    name: "resume_filter", call: .resumeFilter,
    description: """
      End a pause now, so the rules and the mode decide again. This can only take traffic away, \
      so it is applied at once; nothing is filed for a person. Resuming a filter that is not \
      paused is refused with invalidRequest. As nothing is filed, rationale is checked against \
      its limit and not kept. With dryRun true nothing changes and the result says it would be \
      applied. Calls the Control API's resumeFilter.
      """,
    annotations: .write(destructive: false),
    parameters: writeParameters.merging([
      "rationale": """
      Why you resume filtering, at most 500 characters. A resume is applied at once and files no \
      proposal, so nobody reads it and it is not kept.
      """,
      "dryRun": """
      If true, nothing changes: the result says the resume would be applied at once, or the \
      error says why it cannot be. False unless given.
      """,
    ]) { $1 }
  ) { arguments, client throws(ControlError) in
    guard case .resumeFilter(let rationale, let dryRun) = try arguments.request(.resumeFilter)
    else { throw ToolArguments.notThisCall }
    let outcome = try await client.resumeFilter(rationale: rationale, dryRun: dryRun)
    return try .answer(outcome, text: ToolText.text(of: outcome, for: .resumeFilter))
  }
}
