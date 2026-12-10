import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

extension ToolDefinition {
  /// Wraps `listRules`; the arguments are its query.
  static let listRules = ToolDefinition(
    name: "list_rules", call: .listRules,
    description: """
      List the firewall's rules, oldest first: which connections each one covers, whether it \
      allows, denies or asks about them, and its id and revision, which update_rule and \
      remove_rule need. Give action, origin or enabled to list only the rules that have it. \
      Read-only; calls the Control API's listRules.
      """,
    annotations: .readOnly,
    parameters: [
      "action": "Only rules with this action.",
      "origin": "Only rules from this origin.",
      "enabled": "Only rules that are switched on (true) or off (false).",
    ]
  ) { arguments, client throws(ControlError) in
    let rules = try await client.rules(query: arguments.decode(RuleQuery.self))
    return try .answer(
      ControlResponse.rules(rules),
      text: ToolText.list(
        rules, noun: "rules", header: ToolText.ruleHeader, row: ToolText.row))
  }

  /// Wraps `getRule`.
  static let getRule = ToolDefinition(
    name: "get_rule", call: .getRule,
    description: """
      Show one rule by its id: which connections it covers and what it does with them, its \
      lifetime, profile, origin, notes, revision, and who made it and when. Read-only; calls the \
      Control API's getRule.
      """,
    annotations: .readOnly,
    parameters: ["id": "The rule's id, as list_rules shows it."]
  ) { arguments, client throws(ControlError) in
    guard case .getRule(let id) = try arguments.request(.getRule) else {
      throw ToolArguments.notThisCall
    }
    let rule = try await client.rule(id: id)
    return try .answer(rule, text: ToolText.fields(of: rule))
  }

  /// Wraps `listProposals`; the arguments are its query.
  static let listProposals = ToolDefinition(
    name: "list_proposals", call: .listProposals,
    description: """
      List proposals, oldest first: changes that may let more traffic through, which a caller \
      asked for and only a person can approve or reject, in Tiny Bouncer. Each has a status: \
      pending, approved, rejected or expired. Give status to list only those. Read-only; calls \
      the Control API's listProposals.
      """,
    annotations: .readOnly,
    parameters: ["status": "Only proposals with this status."]
  ) { arguments, client throws(ControlError) in
    let proposals = try await client.proposals(query: arguments.decode(ProposalQuery.self))
    return try .answer(
      ControlResponse.proposals(proposals),
      text: ToolText.list(
        proposals, noun: "proposals", header: ToolText.proposalHeader,
        row: ToolText.row))
  }

  /// Wraps `getProposal`.
  static let getProposal = ToolDefinition(
    name: "get_proposal", call: .getProposal,
    description: """
      Show one proposal by its id: the changes it holds, the rationale given for them, who asked, \
      its status, and when it expires or was resolved. Read-only; calls the Control API's \
      getProposal.
      """,
    annotations: .readOnly,
    parameters: [
      "id": "The proposal's id, as list_proposals or the result of a write tool shows it."
    ]
  ) { arguments, client throws(ControlError) in
    guard case .getProposal(let id) = try arguments.request(.getProposal) else {
      throw ToolArguments.notThisCall
    }
    let proposal = try await client.proposal(id: id)
    return try .answer(proposal, text: ToolText.fields(of: proposal))
  }

  /// Wraps `exportRules`.
  static let exportRules = ToolDefinition(
    name: "export_rules", call: .exportRules,
    description: """
      Export the rules as a rules file: file holds each rule's definition, lifetime, enabled \
      state and notes, sorted so the same rules give the same file, and can be given to \
      import_rules as it is. A rule of one profile, or one that lasts until an app quits or the \
      user logs out, cannot be held by a file without changing what it covers: it is left out, \
      and leftOut lists its id. Read-only; calls the Control API's exportRules.
      """,
    annotations: .readOnly
  ) { arguments, client throws(ControlError) in
    guard case .exportRules = try arguments.request(.exportRules) else {
      throw ToolArguments.notThisCall
    }
    let export = try await client.exportRules()
    return try .answer(export, text: ToolText.text(of: export))
  }

  /// Wraps `listAudit`; the arguments are its query.
  static let listAudit = ToolDefinition(
    name: "list_audit", call: .listAudit,
    description: """
      List the audit log, newest first: every change that was made, filed as a proposal or \
      refused, and every proposal that was approved, rejected or expired, with who did it. At \
      most limit entries, 100 unless given. When older entries pass the same arguments, \
      auditPage.nextBefore names the entry to pass as before to read them; auditPage.unreadable \
      counts entries that cannot be read. Read-only; calls the Control API's listAudit.
      """,
    annotations: .readOnly,
    parameters: [
      "since": "Only entries at or after this moment, an ISO 8601 date and time in UTC.",
      "actor": "Only entries by the caller whose verified name is exactly this.",
      "session": "Only entries from this session: one connection's calls.",
      "limit": "At most this many entries, from 1 to 1000; 100 unless given.",
      "before": "Only entries older than this entry id: the nextBefore of an earlier answer.",
    ]
  ) { arguments, client throws(ControlError) in
    let (entries, page) = try await client.audit(query: arguments.decode(AuditQuery.self))
    return try .answer(
      ControlResponse.audit(entries, page: page),
      text: ToolText.list(
        entries, noun: "audit entries", header: ToolText.auditHeader,
        row: ToolText.row) + page.note
        + (page.nextBefore.map {
          "Older entries: call list_audit again with before \($0.uuidString) and the same "
            + "arguments.\n"
        } ?? ""))
  }
}
