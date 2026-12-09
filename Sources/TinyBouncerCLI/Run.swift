import ArgumentParser
import ControlAPI
import TinyBouncerClient

/// Runs the command line `arguments` (without the program name) of `tool` and returns the exit
/// code.
///
/// The executable is a thin wrapper around this, so tests run every command in-process. Help and
/// `--version` go to stdout; usage errors go to stderr with exit code 2, not the parser's 64.
///
/// - Parameters:
///   - tool: The executable, which names itself in help and usage.
///   - client: Makes the Control API client for a caller kind. Asked once, for the kind the
///     command runs as.
///   - serveMCP: Serves MCP on standard input and output with the given client until the agent
///     disconnects, and returns the exit code.
public func run(
  arguments: [String], console: Console, tool: CommandLineTool = .tinybouncer,
  client: @Sendable (CallerKind) -> ControlClient,
  serveMCP: @Sendable (ControlClient) async -> Int32
) async -> Int32 {
  let root = tool.root
  var parsed: any ParsableCommand
  do {
    parsed = try root.parseAsRoot(arguments)
  } catch {
    return report(parserError: error, root: root, console: console)
  }
  if parsed is any ServesMCP {
    // A client made for the MCP server, so the server can never inherit the CLI's role.
    return await serveMCP(client(.mcp))
  }
  guard let command = parsed as? ClientCommand else {
    // A command group, or the parser's own `help` command.
    do {
      try parsed.run()
      return ExitStatus.success
    } catch {
      return report(parserError: error, root: root, console: console)
    }
  }
  let output = Output(console: console, json: command.format.json || !console.isTerminal)
  do {
    return try await command.run(client: client(.cli), output: output)
  } catch {
    output.report(error)
    return ExitStatus.of(error)
  }
}

private func report(
  parserError error: any Error, root: any ParsableCommand.Type, console: Console
) -> Int32 {
  let code = root.exitCode(for: error)
  let message = root.fullMessage(for: error, columns: nil)
  if code.isSuccess {
    console.standardOutput(message + "\n")
    return ExitStatus.success
  }
  console.standardError(message + "\n")
  return code == .validationFailure ? ExitStatus.usage : code.rawValue
}

/// A leaf command: it calls the Control API and writes through `Output`, so error reporting and
/// the exit code of an error live in one place instead of in each command. It returns the exit
/// code of an answer: `ExitStatus.success`, or another for an answer that is not a success, such
/// as a change filed as a proposal.
protocol ClientCommand: ParsableCommand {
  var format: FormatOptions { get }
  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32
}

struct FormatOptions: ParsableArguments {
  @Flag(
    help: """
      Print JSON in the Control API's encoding. The default when standard output is not a \
      terminal.
      """)
  var json = false
}

/// The executable running the commands.
public enum CommandLineTool: Sendable {
  /// `tinybouncer`, the shipping tool, which talks to the system extension.
  case tinybouncer
  /// `tinybouncer-demo`, which is never packaged and talks to a fake extension in its own process.
  case demo

  fileprivate var root: any ParsableCommand.Type {
    switch self {
    case .tinybouncer: TinyBouncer.self
    case .demo: TinyBouncerDemo.self
    }
  }
}

private let commands: [any ParsableCommand.Type] = [
  StatusCommand.self, RulesCommand.self, ProposalsCommand.self, AuditCommand.self,
  SchemaCommand.self,
]

private let version = "\(ControlClient.toolVersion) (Control API \(apiVersion))"

private let commandsDiscussion = """
  Commands other than mcp map one-to-one onto Control API calls, except proposals approve, which \
  reads the proposal first. Output is JSON when --json is \
  passed or standard output is not a terminal. Exit codes: 0 success, 1 other failure, 2 usage \
  error, 3 not permitted, 4 needs a person's approval, 5 extension not running.
  """

struct TinyBouncer: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "tinybouncer",
    abstract: "Control the Tiny Bouncer application firewall.",
    discussion: commandsDiscussion, version: version, subcommands: commands + [MCPCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

/// The same commands, named so that nobody reads the demo policy as their own firewall's.
struct TinyBouncerDemo: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "tinybouncer-demo",
    abstract: "Try the tinybouncer commands on fictional demo data.",
    discussion: """
      Every answer comes from a fake Tiny Bouncer extension inside this process, serving a fixed, \
      fictional demo policy: nothing shown is your firewall, and your firewall is never changed. \
      A change lasts for one command only: each run starts again from the demo policy, so a rule \
      added with `rules add` is gone by the next `rules list`. \
      \(commandsDiscussion)
      """,
    version: version, subcommands: commands + [DemoMCPCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

/// A command group run on its own: a usage error rather than help with exit code 0, so a script
/// such as `tinybouncer rules | jq` cannot succeed on help text.
let missingSubcommand = ValidationError("Missing subcommand")
