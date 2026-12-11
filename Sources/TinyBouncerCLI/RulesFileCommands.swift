import ArgumentParser
import ControlAPI
import Foundation
import TinyBouncerClient
import UntrustedText

struct ExportRulesCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "export",
    abstract: "Write the rules as a .tinybouncer-rules file.",
    discussion: """
      Calls exportRules. Writes the rules file to standard output, or to --output, always as \
      the file's JSON, so `rules export > mine.tinybouncer-rules` works. The file holds every \
      rule it can, sorted by its JSON, so the same rules give the same file. A rule of one \
      profile, or one that lasts until an app quits or the user logs out, cannot be held without \
      changing what it covers: it is left out, and its id named on standard error.
      """)

  @Option(
    name: [.customShort("o"), .customLong("output")],
    help: "Write the file here instead of to standard output.")
  var path: String?

  /// Only how errors and, with --output, the answer are shown: the file is JSON either way.
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let export = try await client.exportRules()
    let file: Data
    do {
      file = try export.file.encoded()
    } catch {
      throw .invalidRequest(reason: "the rules file could not be encoded")
    }
    let count = RulesFileText.rules(export.file.rules.count)
    guard let path else {
      output.write(String(decoding: file, as: UTF8.self))
      let notes = RulesFileText.leftOut(export) + RulesFileText.builtIn(export)
      if !notes.isEmpty { output.console.standardError(notes) }
      return ExitStatus.success
    }
    do {
      try file.write(to: URL(filePath: path), options: .atomic)
    } catch {
      throw .invalidRequest(reason: "the file \(path) could not be written")
    }
    try output.show(
      .export(export),
      text: "Wrote \(count) to \(TerminalText.sanitized(path, limit: .max)).\n"
        + RulesFileText.leftOut(export) + RulesFileText.builtIn(export))
    return ExitStatus.success
  }
}

struct ImportRulesCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "import",
    abstract: "Add the rules of a .tinybouncer-rules file, or propose them all.",
    discussion: """
      Calls importRules. The file is a rules file, as `rules export` writes it; `rules add \
      --file` takes one rule instead. It is read strictly and refused whole over anything this \
      version does not know. Rules there already, with the same definition, lifetime and \
      enabled state, are skipped. The import never changes or removes a rule: a rule with the \
      definition of an entry but another lifetime or enabled state refuses it. When every new \
      rule only takes traffic away, they are all added at once; otherwise they are all filed as \
      one proposal for a person to approve, with exit code 4, and none is added before that. \
      The file, with the request around it, may be at most 64 KiB.
      """)

  @Argument(help: "The rules file, or - for standard input.")
  var file: String

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let data = try RuleFile.read(file, console: output.console)
    let rules: RulesFile
    do {
      rules = try RulesFile(decoding: data)
    } catch {
      throw .invalidRequest(reason: "not a rules file this release reads: \(error)")
    }
    let outcome = try await client.importRules(
      rules, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, output: output)
  }
}

/// How the rules file commands word what they did.
enum RulesFileText {
  /// "1 rule" or "3 rules".
  static func rules(_ count: Int) -> String {
    count == 1 ? "1 rule" : "\(count) rules"
  }

  /// Which rules an export left out, and why; ids only, which the service makes. Nothing when it
  /// left none out.
  static func leftOut(_ export: RulesExport) -> String {
    if export.leftOut.isEmpty { return "" }
    return """
      Left out \(rules(export.leftOut.count)) that a rules file cannot hold, as it belongs to one \
      profile or lasts until an app quits or the user logs out:
      """ + "\n" + export.leftOut.map { "  \($0.uuidString)\n" }.joined()
  }

  /// That an export holds no built-in rule, which every Tiny Bouncer has; nothing when there are
  /// none.
  static func builtIn(_ export: RulesExport) -> String {
    export.builtInCount == 0
      ? ""
      : "Left out \(rules(export.builtInCount)) built in, which every Tiny Bouncer has already.\n"
  }
}
