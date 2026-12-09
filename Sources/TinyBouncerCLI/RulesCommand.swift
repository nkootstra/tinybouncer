import ArgumentParser
import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

struct RulesCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "rules",
    abstract: "Read and change the firewall rules.",
    subcommands: [
      ListRulesCommand.self, ShowRuleCommand.self, AddRuleCommand.self, UpdateRuleCommand.self,
      RemoveRuleCommand.self, ExplainVerdictCommand.self, ExportRulesCommand.self,
      ImportRulesCommand.self,
    ])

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

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let query = RuleQuery(action: action, origin: origin, enabled: enabled.map { $0 == .enabled })
    let rules = try await client.rules(query: query)
    try output.show(.rules(rules), text: RuleText.table(rules))
    return ExitStatus.success
  }
}

struct ShowRuleCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "show",
    abstract: "Show every field of one rule, its revision included.",
    discussion: "Calls getRule. `rules update` and `rules remove` need the revision it shows.")

  @Argument(help: "The rule's id, as `rules list` shows it.", transform: parseID)
  var id: UUID

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let rule = try await client.rule(id: id)
    try output.show(.rule(rule), text: RuleText.detail(rule))
    return ExitStatus.success
  }
}

struct AddRuleCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "add",
    abstract: "Add a rule, or propose it when it would let more traffic through.",
    discussion: """
      Calls addRule. The file holds one rule, not a rules file, which `rules import` takes: \
      one JSON object: "definition", the rule's criteria as in the \
      Control API's schema (tinybouncer schema), and optionally "lifetime" ("forever" or \
      {"until": "<ISO 8601 date>"}), "enabled" (true) and "notes" (""). A key this version does \
      not know is refused. A change that only takes traffic away is made at once; one that may \
      let more through is filed as a proposal for a person to approve, with exit code 4.
      """)

  @Option(help: "A JSON file holding the rule, or - for standard input.")
  var file: String

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let rule = try RuleFile.newRule(from: try RuleFile.read(file, console: output.console))
    let outcome = try await client.addRule(
      rule, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .add, output: output)
  }
}

/// `--enable` or `--disable`: either sets `RuleUpdate.enabled`, neither leaves it as it is.
enum EnableSwitch: EnumerableFlag {
  case enable, disable

  static func help(for value: Self) -> ArgumentHelp? {
    switch value {
    case .enable: "Switch the rule on."
    case .disable: "Switch the rule off."
    }
  }
}

struct UpdateRuleCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "update",
    abstract: "Change a rule, or propose the change when it would let more traffic through.",
    discussion: """
      Calls updateRule. Give the revision `rules show` reports: if the rule changed since, nothing \
      is changed. The file holds the JSON "set" object: any of "definition", which replaces the \
      whole definition, "lifetime", "enabled" and "notes". --enable, --disable and --notes set \
      the same fields; a field may be set only once. A change that may let more traffic through \
      is filed as a proposal for a person to approve, with exit code 4.
      """)

  @Argument(help: "The rule's id, as `rules list` shows it.", transform: parseID)
  var id: UUID

  @Option(help: "The revision of the rule you read, as `rules show` reports it.")
  var ifRevision: Int

  @Option(help: "A JSON file holding what to set, or - for standard input.")
  var file: String?

  @Flag var enabled: EnableSwitch?

  @Option(help: "Replace the rule's notes.")
  var notes: String?

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func validate() throws {
    guard file != nil || enabled != nil || notes != nil else {
      throw ValidationError("Nothing to change: give --file, --enable, --disable or --notes.")
    }
  }

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    var set = RuleUpdate()
    if let file {
      set = try RuleFile.update(from: try RuleFile.read(file, console: output.console))
    }
    if let enabled {
      guard set.enabled == nil else { throw RuleFile.setTwice("enabled", flag: "--\(enabled)") }
      set.enabled = enabled == .enable
    }
    if let notes {
      guard set.notes == nil else { throw RuleFile.setTwice("notes", flag: "--notes") }
      set.notes = notes
    }
    let outcome = try await client.updateRule(
      id: id, ifRevision: ifRevision, set: set, rationale: change.rationale,
      dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .update, output: output)
  }
}

struct RemoveRuleCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "remove",
    abstract: "Remove a rule, or propose removing it when that would let more traffic through.",
    discussion: """
      Calls removeRule. Give the revision `rules show` reports: if the rule changed since, nothing \
      is removed. Removing an allow rule is done at once; removing a deny or ask rule is filed as \
      a proposal for a person to approve, with exit code 4.
      """)

  @Argument(help: "The rule's id, as `rules list` shows it.", transform: parseID)
  var id: UUID

  @Option(help: "The revision of the rule you read, as `rules show` reports it.")
  var ifRevision: Int

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.removeRule(
      id: id, ifRevision: ifRevision, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .remove, output: output)
  }
}

/// What every write takes besides the change itself.
struct ChangeOptions: ParsableArguments {
  @Option(
    name: .customLong("why"),
    help: """
      Why you make the change, in at most 500 characters: the person who reads the proposal sees \
      it as your words, and the audit log keeps it.
      """)
  var rationale = ""

  @Flag(help: "Say whether the change would be made or proposed, and change nothing.")
  var dryRun = false
}

/// An id on the command line: a UUID, in either case.
func parseID(_ text: String) throws -> UUID {
  guard let id = UUID(uuidString: text) else {
    throw ValidationError("Not an id: ids look like 6F0C6E2A-0B1D-4B8E-9C11-000000000001.")
  }
  return id
}
