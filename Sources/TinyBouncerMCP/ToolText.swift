import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

/// The text part of tool results, for clients that read only text. Every value a caller or a
/// rule's author chose is escaped and cut short here; the structured part keeps it whole.
enum ToolText {
  /// The most items a list shows as text, so a large rule set or audit log cannot fill the
  /// agent's context. The structured content holds all of them.
  static let listLimit = 50
  /// The most Unicode scalars a field of a single rule or proposal shows, such as its notes.
  static let fieldLimit = 300

  /// A table of `items` under `header`, at most `listLimit` rows, saying how many of how many it
  /// shows when it shows fewer than all.
  static func list<Item>(
    _ items: [Item], noun: String, header: [String],
    row: (Item) -> [String]
  ) -> String {
    guard !items.isEmpty else { return "No \(noun).\n" }
    let shown = items.prefix(listLimit)
    var text = TerminalText.table([header] + shown.map(row))
    if shown.count < items.count {
      text +=
        "Showing \(shown.count) of \(items.count) \(noun); the structured content has "
        + "all of them.\n"
    }
    return text
  }

  /// One label and value per line, the values escaped and cut at `fieldLimit`.
  static func fields(_ fields: [(label: String, value: String)]) -> String {
    let width = fields.map(\.label.count).max() ?? 0
    return fields.map { label, value in
      label + String(repeating: " ", count: width - label.count + 2)
        + TerminalText.sanitized(value, limit: fieldLimit) + "\n"
    }.joined()
  }

  static let ruleHeader = [
    "ID", "REV", "ACTION", "PRIORITY", "STATE", "PROCESS", "REMOTE", "TRAFFIC", "ORIGIN", "NOTES",
  ]

  /// A rule as a row under `ruleHeader`.
  static func row(_ rule: Rule) -> [String] {
    let definition = rule.definition
    return [
      rule.id.uuidString, String(rule.revision), definition.action.rawValue,
      definition.priority.rawValue, rule.enabled ? "enabled" : "disabled", process(of: definition),
      remote(definition.remote), traffic(of: definition), rule.origin.rawValue, rule.notes,
    ]
  }

  static func fields(of rule: Rule) -> String {
    let definition = rule.definition
    return fields(
      [
        ("ID", rule.id.uuidString), ("Revision", String(rule.revision)),
        ("Action", definition.action.rawValue), ("Priority", definition.priority.rawValue),
        ("State", rule.enabled ? "enabled" : "disabled"),
        ("Process", process(of: definition)), ("Owner", definition.owner.rawValue),
        ("Remote", remote(definition.remote)), ("Traffic", traffic(of: definition)),
        ("Lifetime", lifetime(rule.lifetime)), ("Profile", rule.profile ?? "every profile"),
        ("Origin", rule.origin.rawValue), ("Created by", rule.createdBy),
        ("Created at", rule.createdAt.formatted(.iso8601)), ("Notes", rule.notes),
      ])
  }

  static let proposalHeader = ["ID", "STATUS", "REQUESTED BY", "EXPIRES", "CHANGES", "RATIONALE"]

  /// A proposal as a row under `proposalHeader`.
  static func row(_ proposal: Proposal) -> [String] {
    [
      proposal.id.uuidString, proposal.status.shown(\.rawValue), proposal.requestedBy,
      proposal.expiresAt.formatted(.iso8601),
      proposal.changes.map(summary(of:)).joined(separator: "; "), proposal.rationale,
    ]
  }

  static func fields(of proposal: Proposal) -> String {
    var fields: [(label: String, value: String)] = [
      ("ID", proposal.id.uuidString), ("Status", proposal.status.shown(\.rawValue)),
      ("Requested by", proposal.requestedBy),
      ("Created at", proposal.createdAt.formatted(.iso8601)),
      ("Expires at", proposal.expiresAt.formatted(.iso8601)),
    ]
    if let resolvedBy = proposal.resolvedBy { fields.append(("Resolved by", resolvedBy)) }
    if let resolvedAt = proposal.resolvedAt {
      fields.append(("Resolved at", resolvedAt.formatted(.iso8601)))
    }
    fields.append(("Rationale", proposal.rationale))
    let shown = proposal.changes.prefix(listLimit)
    for (index, change) in shown.enumerated() {
      fields.append(("Change \(index + 1)", summary(of: change)))
    }
    var text = Self.fields(fields)
    if shown.count < proposal.changes.count {
      text +=
        "Showing \(shown.count) of \(proposal.changes.count) changes; the structured content has "
        + "all of them.\n"
    }
    return text
  }

  static let auditHeader = [
    "AT", "ACTION", "RESULT", "ACTOR", "ROLE", "CLAIMED CLIENT", "RULE", "PROPOSAL",
  ]

  /// An audit entry as a row under `auditHeader`.
  static func row(_ entry: AuditEntry) -> [String] {
    let identity = entry.actor.identity
    return [
      entry.at.formatted(.iso8601), entry.action.shown(\.rawValue), entry.result.shown(\.rawValue),
      "\(identity.name) (\(identity.kind.shown(\.rawValue)))",
      entry.actor.role?.shown(\.rawValue) ?? "",
      entry.actor.claimedClient.map { "\($0.name) \($0.version)" } ?? "",
      entry.ruleID?.uuidString ?? "", entry.proposalID?.uuidString ?? "",
    ]
  }

  /// One change of a proposal in a few words; a change this version cannot read is marked
  /// unknown, with its JSON.
  static func summary(of change: Open<PolicyChange>) -> String {
    change.shown { change in
      switch change {
      case .addRule(let rule):
        let definition = rule.definition
        return "add \(definition.action.rawValue) \(process(of: definition)) to "
          + "\(remote(definition.remote)) \(traffic(of: definition))"
      case .removeRule(let id, let ifRevision):
        return "remove rule \(id.uuidString) at revision \(ifRevision)"
      case .updateRule(let id, let ifRevision, let set):
        let keys = [
          set.definition.map { _ in "definition" }, set.lifetime.map { _ in "lifetime" },
          set.enabled.map { "enabled \($0)" }, set.notes.map { _ in "notes" },
        ].compactMap(\.self)
        return "update rule \(id.uuidString) at revision \(ifRevision): set "
          + keys.joined(separator: ", ")
      case .setMode(let mode):
        return "set the mode to \(mode.rawValue)"
      case .pauseFilter(let minutes):
        return "pause the filter for \(minutes) minutes, allowing every connection"
      case .resumeFilter:
        return "resume the filter"
      case .setAgentAccess(let access):
        return "turn agent access \(access.rawValue)"
      case .setAgentNarrowAllow(let setting):
        return "turn narrow allows by agents \(setting.rawValue)"
      }
    }
  }

  /// The kind of change a write tool asked for.
  enum Change {
    case add, remove, update, setMode, pauseFilter, resumeFilter
  }

  /// What came of a change, in one or two sentences. A proposal is said to be a success, as it
  /// is, so an agent does not retry it or look for another way.
  static func text(of outcome: ChangeOutcome, for change: Change) -> String {
    let rule = outcome.rule.map(\.id.uuidString) ?? "?"
    let effect = outcome.effect.map { TerminalText.sanitized($0.shown(\.rawValue)) } ?? "unknown"
    let sentence =
      switch outcome.status {
      case .known(.applied):
        switch change {
        case .add where outcome.isNarrowAllow:
          "Applied at once, as a narrow allow: added rule \(rule). \(narrowAllowSentence(outcome))"
        case .update where outcome.isNarrowAllow:
          "Applied at once, as a narrow allow: updated rule \(rule), now at revision "
            + "\(outcome.rule?.revision ?? 0). \(narrowAllowSentence(outcome))"
        case .add: "Applied: added rule \(rule). The change only takes traffic away."
        case .remove: "Applied: removed rule \(rule). The change only takes traffic away."
        case .update:
          "Applied: updated rule \(rule), now at revision \(outcome.rule?.revision ?? 0). The "
            + "change only takes traffic away."
        case .setMode:
          "Applied: the mode is \(outcome.mode.map(shown) ?? "?") now. The change only takes "
            + "traffic away."
        case .pauseFilter:
          "Applied: the filter is \(outcome.filter.map(shown) ?? "?") now; every connection is "
            + "allowed until the pause ends."
        case .resumeFilter:
          "Applied: the filter is \(outcome.filter.map(shown) ?? "?") now. The change only takes "
            + "traffic away."
        }
      case .known(.proposed):
        "Filed as proposal \(outcome.proposal.map(\.id.uuidString) ?? "?") for a person to "
          + "approve in Tiny Bouncer; nothing has changed yet. This is a success, not an error: "
          + "tell the user to review the proposal, and do not retry or try another way."
      case .known(.wouldApply) where outcome.effect == .known(.widening):
        "Dry run, nothing changed: the change is widening, but it is a narrow allow that a person "
          + "has allowed agents to make, so it would be applied at once."
      case .known(.wouldApply):
        "Dry run, nothing changed: the change is \(effect), so it would be applied at once."
      case .known(.wouldPropose):
        "Dry run, nothing changed: the change is \(effect), so it would be filed as a proposal "
          + "for a person to approve."
      case .unknown:
        "The Tiny Bouncer extension answered with a status this server does not know "
          + "(\(TerminalText.sanitized(outcome.status.shown(\.rawValue)))); the structured content "
          + "has its answer. Do not assume the change was made."
      }
    return sentence + "\n"
  }

  /// How many rules an export holds and which it left out, then the file as escaped JSON, for a
  /// client that reads only text: at most `listLimit` rules and ids of each, saying so.
  static func text(of export: RulesExport) -> String {
    let count = export.file.rules.count
    var text = "The rules file holds \(count) \(count == 1 ? "rule" : "rules")."
    if !export.leftOut.isEmpty {
      let shown = export.leftOut.prefix(listLimit)
      text +=
        " Left out, as a file cannot hold them: "
        + shown.map(\.uuidString).joined(separator: ", ")
        + (shown.count < export.leftOut.count
          ? " and \(export.leftOut.count - shown.count) more" : "") + "."
    }
    var file = export.file
    if count > listLimit {
      file.rules = Array(file.rules.prefix(listLimit))
      text +=
        " Showing a file of the first \(listLimit) of them, which is not the whole export; the "
        + "structured content has all of them."
    }
    let json = (try? file.encoded()).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
    return text + "\n" + TerminalText.escapingJSON(json) + "\n"
  }

  /// What came of an import, in one or two sentences; like `text(of:for:)`, a proposal is said
  /// to be a success.
  static func text(of outcome: ImportOutcome) -> String {
    let effect = outcome.effect.map { TerminalText.sanitized($0.shown(\.rawValue)) } ?? "unknown"
    let counts = "\(outcome.added) to add, \(outcome.skipped) skipped as there already"
    let ids = (outcome.rules ?? []).map(\.id.uuidString).joined(separator: ", ")
    let sentence =
      switch outcome.status {
      case .known(.applied):
        "Applied: added \(outcome.added) (\(ids)), skipped \(outcome.skipped) there already. "
          + "The import only takes traffic away."
      case .known(.proposed):
        "Filed as proposal \(outcome.proposal.map(\.id.uuidString) ?? "?") for a person to "
          + "approve in Tiny Bouncer, with \(counts); nothing has changed yet. This is a success, "
          + "not an error: tell the user to review the proposal, and do not retry or try another "
          + "way."
      case .known(.wouldApply):
        "Dry run, nothing changed: \(counts). The import is \(effect), so it would be applied at "
          + "once."
      case .known(.wouldPropose):
        "Dry run, nothing changed: \(counts). The import is \(effect), so it would be filed as a "
          + "proposal for a person to approve."
      case .unknown:
        "The Tiny Bouncer extension answered with a status this server does not know "
          + "(\(TerminalText.sanitized(outcome.status.shown(\.rawValue)))); the structured content "
          + "has its answer. Do not assume the import was made."
      }
    return sentence + "\n"
  }

  /// A mode, or one this version does not know, escaped.
  private static func shown(_ mode: Open<OperationMode>) -> String {
    TerminalText.sanitized(mode.shown(\.rawValue))
  }

  /// `running`, `paused until <date>`, `off`, or a state this version does not know, escaped.
  private static func shown(_ filter: Open<FilterState>) -> String {
    switch filter {
    case .known(.running): "running"
    case .known(.paused(let until)): "paused until \(until.formatted(.iso8601))"
    case .known(.off): "off"
    case .unknown(let value): TerminalText.sanitized("unknown: \(value)", limit: 300)
    }
  }

  /// Protocol, direction and ports, such as `tcp out 443` or `any in+out any`.
  static func traffic(of definition: RuleDefinition) -> String {
    let direction =
      switch definition.direction {
      case .outgoing: "out"
      case .incoming: "in"
      case .both: "in+out"
      }
    let ports = definition.ports.ranges.map { $0.map(\.description).joined(separator: ",") }
    return "\(definition.protocol.rawValue) \(direction) \(ports ?? "any")"
  }

  static func process(of definition: RuleDefinition) -> String {
    guard let via = definition.via else { return name(of: definition.process) }
    return "\(name(of: definition.process)) via \(name(of: via))"
  }

  private static func name(of process: ProcessMatch) -> String {
    switch process {
    case .any: "any process"
    case .codeID(let codeID): codeID.text
    case .path(let path): path
    }
  }

  static func remote(_ remote: RemoteMatch) -> String {
    switch remote {
    case .any: "anywhere"
    case .localNetwork: "local network"
    case .host(let host): host.text
    case .domain(let domain): "domain \(domain.text)"
    case .ip(let range): range.description
    }
  }

  private static func lifetime(_ lifetime: RuleLifetime) -> String {
    switch lifetime {
    case .forever: "forever"
    case .untilQuit: "until the app quits"
    case .untilLogout: "until logout"
    case .until(let date): "until \(date.formatted(.iso8601))"
    }
  }
}

extension ChangeOutcome {
  /// Whether the rule an `applied` outcome carries is an enabled allow rule. Below `editor` the
  /// gate makes nothing like it but a narrow allow a person has allowed: disabling an allow rule
  /// leaves it disabled, and every other allow waits as a proposal.
  fileprivate var isNarrowAllow: Bool {
    guard let rule else { return false }
    return rule.definition.action == .allow && rule.enabled
  }
}

extension ToolText {
  /// Which program may reach what, for how long, escaped, and who can undo it.
  fileprivate static func narrowAllowSentence(_ outcome: ChangeOutcome) -> String {
    guard let rule = outcome.rule else { return "" }
    let until =
      if case .until(let date) = rule.lifetime { "until \(date.formatted(.iso8601))" } else {
        "for a limited time"
      }
    let what =
      TerminalText.sanitized(
        "\(process(of: rule.definition)) may reach \(remote(rule.definition.remote)) "
          + "\(traffic(of: rule.definition)) \(until)", limit: 1000)
    return what + ". The person can see it in Tiny Bouncer and undo it; nothing wider was allowed."
  }
}
