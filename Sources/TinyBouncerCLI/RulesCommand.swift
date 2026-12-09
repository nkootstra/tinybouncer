import ArgumentParser
import ControlAPI
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

struct RulesCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "rules",
    abstract: "Read the firewall rules.",
    subcommands: [ListRulesCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

extension RuleAction: ExpressibleByArgument {}
extension RuleOrigin: ExpressibleByArgument {}

/// `--enabled` or `--disabled`: either sets `RuleQuery.enabled`, neither leaves it unset.
enum EnabledFilter: EnumerableFlag {
  case enabled, disabled

  static func help(for value: Self) -> ArgumentHelp? {
    switch value {
    case .enabled: "Only rules that are switched on."
    case .disabled: "Only rules that are switched off."
    }
  }
}

/// `--approved` or `--unapproved`: either sets `RuleQuery.approved`, neither leaves it unset.
enum ApprovedFilter: EnumerableFlag {
  case approved, unapproved

  static func help(for value: Self) -> ArgumentHelp? {
    switch value {
    case .approved: "Only rules a person has accepted."
    case .unapproved: "Only rules waiting for a person's approval, such as agent proposals."
    }
  }
}

struct ListRulesCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "list",
    abstract: "List the rules, oldest first.",
    discussion: "Calls listRules. Each filter flag sets one field of its query; they combine.")

  @Option(help: "Only rules with this action.")
  var action: RuleAction?

  @Option(help: "Only rules from this origin.")
  var origin: RuleOrigin?

  @Flag var enabled: EnabledFilter?
  @Flag var approved: ApprovedFilter?
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) {
    let query = RuleQuery(
      action: action, origin: origin, enabled: enabled.map { $0 == .enabled },
      approved: approved.map { $0 == .approved })
    let rules = try await client.rules(query: query)
    try output.show(.rules(rules), text: Self.text(for: rules))
  }

  private static func text(for rules: [Rule]) -> String {
    guard !rules.isEmpty else { return "No rules.\n" }
    let header = [
      "ID", "ACTION", "STATE", "PROCESS", "REMOTE", "PORTS", "PROTOCOL", "DIRECTION", "ORIGIN",
      "NOTES",
    ]
    return TerminalText.table(
      [header]
        + rules.map { rule in
          let definition = rule.definition
          return [
            rule.id.uuidString, definition.action.rawValue, state(of: rule),
            process(of: definition), remote(definition.remote), ports(definition.ports),
            definition.protocol.rawValue, definition.direction.rawValue, rule.origin.rawValue,
            rule.notes,
          ]
        })
  }

  private static func state(of rule: Rule) -> String {
    let words = [rule.enabled ? nil : "disabled", rule.approved ? nil : "unapproved"]
      .compactMap { $0 }
    return words.isEmpty ? "active" : words.joined(separator: ", ")
  }

  private static func process(of definition: RuleDefinition) -> String {
    guard let via = definition.via else { return name(of: definition.process) }
    return "\(name(of: definition.process)) via \(name(of: via))"
  }

  private static func name(of process: ProcessMatch) -> String {
    switch process {
    case .any: "any"
    case .codeID(let codeID): codeID
    case .path(let path): path
    }
  }

  private static func remote(_ remote: RemoteMatch) -> String {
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
