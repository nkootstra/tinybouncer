import ArgumentParser
import ControlAPI
import ControlClient

/// Runs the `tinybouncer` command line `arguments` (without the program name) and returns the
/// exit code.
///
/// The executable is a thin wrapper around this, so tests run every command in-process. Help and
/// `--version` go to stdout; usage errors go to stderr with exit code 2, not the parser's 64.
public func run(arguments: [String], client: ControlClient, console: Console) async -> Int32 {
  var parsed: any ParsableCommand
  do {
    parsed = try TinyBouncer.parseAsRoot(arguments)
  } catch {
    return report(parserError: error, console: console)
  }
  guard let command = parsed as? ClientCommand else {
    // A command group, or the parser's own `help` command.
    do {
      try parsed.run()
      return ExitStatus.success
    } catch {
      return report(parserError: error, console: console)
    }
  }
  let output = Output(console: console, json: command.format.json || !console.isTerminal)
  do {
    try await command.run(client: client, output: output)
    return ExitStatus.success
  } catch {
    output.report(error)
    return ExitStatus.of(error)
  }
}

private func report(parserError error: any Error, console: Console) -> Int32 {
  let code = TinyBouncer.exitCode(for: error)
  let message = TinyBouncer.fullMessage(for: error, columns: nil)
  if code.isSuccess {
    console.standardOutput(message + "\n")
    return ExitStatus.success
  }
  console.standardError(message + "\n")
  return code == .validationFailure ? ExitStatus.usage : code.rawValue
}

/// A leaf command: it reads from the Control API and writes through `Output`, so the exit code
/// and error reporting live in one place instead of in each command.
protocol ClientCommand: ParsableCommand {
  var format: FormatOptions { get }
  func run(client: ControlClient, output: Output) async throws(ControlError)
}

struct FormatOptions: ParsableArguments {
  @Flag(
    help: """
      Print JSON in the Control API's encoding. The default when standard output is not a \
      terminal.
      """)
  var json = false
}

struct TinyBouncer: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "tinybouncer",
    abstract: "Control the Tiny Bouncer application firewall.",
    discussion: """
      Commands map one-to-one onto Control API calls. Output is \
      JSON when --json is passed or standard output is not a terminal. Exit codes: 0 success, 1 other failure, 2 usage error, 3 not \
      permitted, 4 needs a person's approval, 5 extension not running.
      """,
    version: "\(toolVersion) (Control API \(apiVersion))",
    subcommands: [StatusCommand.self, RulesCommand.self, SchemaCommand.self])

  /// No release has been made yet; set at the first one.
  static let toolVersion = "0.0.0-dev"

  func run() throws {
    throw missingSubcommand
  }
}

/// A command group run on its own: a usage error rather than help with exit code 0, so a script
/// such as `tinybouncer rules | jq` cannot succeed on help text.
let missingSubcommand = ValidationError("Missing subcommand")
