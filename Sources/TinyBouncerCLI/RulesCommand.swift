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
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) {
    let query = RuleQuery(action: action, origin: origin, enabled: enabled.map { $0 == .enabled })
    let rules = try await client.rules(query: query)
    try output.show(.rules(rules), text: Self.text(for: rules))
  }

  private static func text(for rules: [Rule]) -> String {
    guard !rules.isEmpty else { return "No rules.\n" }
    let header = [
      "ID", "ACTION", "PRIORITY", "STATE", "PROCESS", "REMOTE", "TRAFFIC", "ORIGIN", "NOTES",
    ]
    return TerminalText.table(
      [header]
        + rules.map { rule in
          let definition = rule.definition
          return [
            rule.id.uuidString, definition.action.rawValue,
            // Only high is shown, so the rules that beat all others stand out.
            definition.priority == .high ? "high" : "", rule.enabled ? "active" : "disabled",
            process(of: definition), remote(definition.remote), traffic(of: definition),
            rule.origin.rawValue, rule.notes,
          ]
        })
  }

  /// Protocol, direction and ports in one cell, such as `tcp out 443` or `any in+out any`.
  private static func traffic(of definition: RuleDefinition) -> String {
    let direction =
      switch definition.direction {
      case .outgoing: "out"
      case .incoming: "in"
      case .both: "in+out"
      }
    return "\(definition.protocol.rawValue) \(direction) \(ports(definition.ports))"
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
