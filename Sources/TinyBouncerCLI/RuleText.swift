import ControlAPI
import Foundation
import TinyBouncerCore
import UntrustedText

/// How the commands show rules to a person, unescaped: `TerminalText.table` escapes every cell.
/// One place, so a rule reads the same in `rules list`, `rules show`, the outcome of a write and
/// a proposal.
enum RuleText {
  /// The header of `rules list`.
  static let header = [
    "ID", "ACTION", "PRIORITY", "STATE", "PROCESS", "REMOTE", "TRAFFIC", "ORIGIN", "NOTES",
  ]

  /// One row under `header`.
  static func row(_ rule: Rule) -> [String] {
    let definition = rule.definition
    return [
      rule.id.uuidString, definition.action.rawValue, priority(definition),
      state(enabled: rule.enabled), process(of: definition), remote(definition.remote),
      traffic(of: definition), origin(rule.origin), rule.notes,
    ]
  }

  /// `rules list` as a table, or a sentence when there is nothing to list.
  static func table(_ rules: [Rule]) -> String {
    guard !rules.isEmpty else { return "No rules.\n" }
    return TerminalText.table([header] + rules.map(row))
  }

  /// A rule a change would add, as a table under the columns of `rules list` it has, with the
  /// owner and lifetime besides: a person approving it sees every field that decides traffic.
  static func table(_ rule: NewRule) -> String {
    let definition = rule.definition
    return TerminalText.table([
      [
        "ACTION", "PRIORITY", "STATE", "PROCESS", "OWNER", "REMOTE", "TRAFFIC", "LIFETIME",
        "NOTES",
      ],
      [
        definition.action.rawValue, priority(definition), state(enabled: rule.enabled),
        process(of: definition), definition.owner.rawValue, remote(definition.remote),
        traffic(of: definition), lifetime(rule.lifetime), rule.notes,
      ],
    ])
  }

  /// A definition on its own, as an update would set it: every criterion.
  static func table(_ definition: RuleDefinition) -> String {
    TerminalText.table([
      ["ACTION", "PRIORITY", "PROCESS", "OWNER", "REMOTE", "TRAFFIC"],
      [
        definition.action.rawValue, priority(definition), process(of: definition),
        definition.owner.rawValue, remote(definition.remote), traffic(of: definition),
      ],
    ])
  }

  /// Every field of a rule, one per line, for `rules show`: the revision a write must name, and
  /// the owner and lifetime the list leaves out.
  static func detail(_ rule: Rule) -> String {
    let definition = rule.definition
    return TerminalText.table(
      [
        ["ID", rule.id.uuidString],
        ["Revision", String(rule.revision)],
        ["Action", definition.action.rawValue],
        ["Priority", definition.priority.rawValue],
        ["State", state(enabled: rule.enabled)],
        ["Process", process(of: definition)],
        ["Owner", definition.owner.rawValue],
        ["Remote", remote(definition.remote)],
        ["Traffic", traffic(of: definition)],
        ["Lifetime", lifetime(rule.lifetime)],
        ["Profile", rule.profile ?? "every profile"],
        ["Origin", origin(rule.origin)],
        ["Created by", rule.createdBy],
      ]
        // A built-in rule ships with the product, not at a moment.
        + (rule.origin == .builtIn ? [] : [["Created at", rule.createdAt.iso8601Text]])
        + [["Notes", rule.notes]])
  }

  /// Where a rule came from, as a person reads it: `built in` for a rule that ships with the
  /// product, the origin's own word otherwise.
  static func origin(_ origin: RuleOrigin) -> String {
    origin == .builtIn ? "built in" : origin.rawValue
  }

  /// Only high is shown in a table, so the rules that beat all others stand out.
  static func priority(_ definition: RuleDefinition) -> String {
    definition.priority == .high ? "high" : ""
  }

  static func state(enabled: Bool) -> String {
    enabled ? "active" : "disabled"
  }

  /// Protocol, direction and ports in one cell, such as `tcp out 443` or `any in+out any`.
  static func traffic(of definition: RuleDefinition) -> String {
    let direction =
      switch definition.direction {
      case .outgoing: "out"
      case .incoming: "in"
      case .both: "in+out"
      }
    return "\(definition.protocol.rawValue) \(direction) \(ports(definition.ports))"
  }

  static func process(of definition: RuleDefinition) -> String {
    guard let via = definition.via else { return name(of: definition.process) }
    return "\(name(of: definition.process)) via \(name(of: via))"
  }

  static func lifetime(_ lifetime: RuleLifetime) -> String {
    switch lifetime {
    case .forever: "forever"
    case .untilQuit: "until the app quits"
    case .untilLogout: "until logout"
    case .until(let date): "until \(date.iso8601Text)"
    }
  }

  private static func name(of process: ProcessMatch) -> String {
    switch process {
    case .any: "any"
    case .codeID(let codeID): codeID.text
    case .path(let path): path
    }
  }

  static func remote(_ remote: RemoteMatch) -> String {
    switch remote {
    case .any: "any"
    case .localNetwork: "local network"
    case .host(let host): host.text
    case .domain(let domain): "domain \(domain.text)"
    case .ip(let range): range.description
    }
  }

  private static func ports(_ ports: PortMatch) -> String {
    ports.ranges.map { $0.map(\.description).joined(separator: ",") } ?? "any"
  }
}
