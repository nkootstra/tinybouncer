import ArgumentParser
import ControlAPI
import TinyBouncerClient
import UntrustedText

/// Runs the command line `arguments` (without the program name) of `tool` and returns the exit
/// code.
///
/// The executable is a thin wrapper around this, so tests run every command in-process. Help and
/// `--version` go to stdout; usage errors go to stderr with exit code 2, not the parser's 64, and
/// escaped, since they can repeat any argument.
///
/// - Parameters:
///   - tool: The executable, which names itself in help and usage. Only `.demo` takes `--as`.
///   - client: Makes the Control API client a command needs. Asked once, for the caller kind the
///     command runs as and, in the demo tool only, the role `--as` asked for.
///   - serveMCP: Serves MCP on standard input and output with the given client until the agent
///     disconnects, and returns the exit code.
public func run(
  arguments: [String], console: Console, tool: CommandLineTool = .tinybouncer,
  client: @Sendable (ClientNeed) -> ControlClient,
  serveMCP: @Sendable (ControlClient) async -> Int32
) async -> Int32 {
  let root = tool.root
  let given = arguments
  var arguments = arguments
  var demoRole: CallerRole?
  var parsed: any ParsableCommand
  do {
    if tool == .demo {
      demoRole = try takeDemoRole(from: &arguments)
    }
    parsed = try root.parseAsRoot(arguments)
    if parsed is any ServesMCP, demoRole != nil {
      throw ValidationError(
        "--as does not apply to mcp: the demo's MCP server always runs as agent.")
    }
  } catch {
    return report(parserError: error, root: root, arguments: given, console: console)
  }
  if parsed is any ServesMCP {
    // A client made for the MCP server, so the server can never inherit the CLI's role.
    return await serveMCP(client(ClientNeed(kind: .mcp)))
  }
  guard let command = parsed as? ClientCommand else {
    // A command group, or the parser's own `help` command.
    do {
      try parsed.run()
      return ExitStatus.success
    } catch {
      return report(parserError: error, root: root, arguments: given, console: console)
    }
  }
  let output = Output(console: console, json: command.format.json || !console.isTerminal)
  do {
    let client = client(ClientNeed(kind: .cli, demoRole: demoRole))
    return try await command.run(client: client, output: output)
  } catch {
    output.report(error)
    return ExitStatus.of(error)
  }
}

/// What a command needs a client for: the executable calling, and in `tinybouncer-demo` the role
/// the person asked the fake extension to give it with `--as`.
public struct ClientNeed: Hashable, Sendable {
  public var kind: CallerKind
  /// The role `tinybouncer-demo --as` asked for; nil leaves it to the extension, as it always is
  /// for `tinybouncer` and for `mcp`.
  public var demoRole: CallerRole?

  public init(kind: CallerKind, demoRole: CallerRole? = nil) {
    self.kind = kind
    self.demoRole = demoRole
  }
}

/// Takes a leading `--as <role>` or `--as=<role>` off `arguments`. It comes before the command, so
/// the commands, which both tools share, never declare it, and `tinybouncer` refuses it as the
/// unknown option it is.
private func takeDemoRole(from arguments: inout [String]) throws -> CallerRole? {
  guard let first = arguments.first, first == "--as" || first.hasPrefix("--as=") else {
    return nil
  }
  let name: String?
  if first == "--as" {
    name = arguments.dropFirst().first
    arguments.removeFirst(min(2, arguments.count))
  } else {
    name = String(first.dropFirst("--as=".count))
    arguments.removeFirst()
  }
  let roles = CallerRole.allCases.map(\.rawValue).joined(separator: ", ")
  guard let name, let role = CallerRole(rawValue: name) else {
    throw ValidationError("--as needs a role: one of \(roles).")
  }
  return role
}

private func report(
  parserError error: any Error, root: any ParsableCommand.Type, arguments: [String],
  console: Console
) -> Int32 {
  let code = root.exitCode(for: error)
  if code.isSuccess {
    // Help, version or a completion script: the parser's own text, with no argument in it.
    console.standardOutput(
      TerminalText.sanitizedLines(root.fullMessage(for: error, columns: nil)) + "\n")
    return ExitStatus.success
  }
  console.standardError(escapedError(error, root: root, arguments: arguments) + "\n")
  return code == .validationFailure ? ExitStatus.usage : code.rawValue
}

/// The parser's text for a refused command line, escaped: its message can repeat any argument,
/// such as "The value '…' is invalid for '--port <port>'". Only the line feeds keep their place,
/// and when an argument holds one, the message is escaped as one line, so a value can neither
/// act on the terminal nor print a line that looks like the parser's.
private func escapedError(
  _ error: any Error, root: any ParsableCommand.Type, arguments: [String]
) -> String {
  let full = root.fullMessage(for: error, columns: nil)
  let message = root.message(for: error)
  guard arguments.contains(where: { $0.unicodeScalars.contains("\n") }), !message.isEmpty,
    let range = full.firstRange(of: message)
  else { return TerminalText.sanitizedLines(full) }
  return TerminalText.sanitizedLines(String(full[..<range.lowerBound]))
    + TerminalText.sanitized(message, limit: .max)
    + TerminalText.sanitizedLines(String(full[range.upperBound...]))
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
public enum CommandLineTool: Hashable, Sendable {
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
  StatusCommand.self, VersionCommand.self, RulesCommand.self, ModeCommand.self, FilterCommand.self,
  AgentsCommand.self, ProposalsCommand.self, AuditCommand.self,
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
    usage: "tinybouncer-demo [--as <role>] <subcommand>",
    discussion: """
      Every answer comes from a fake Tiny Bouncer extension inside this process, serving a fixed, \
      fictional demo policy: nothing shown is your firewall, and your firewall is never changed. \
      A change lasts for one command only: each run starts again from the demo policy, so a rule \
      added with `rules add` is gone by the next `rules list`. \
      \(commandsDiscussion)

      --as reader|agent|operator|editor|admin, before the command, runs it with that role, such \
      as `tinybouncer-demo --as editor proposals approve <id>`; without it, commands run as \
      agent. Only this demo tool has --as: the real role comes from the Tiny Bouncer system \
      extension, which decides it from the calling program, never from the command line. mcp \
      always runs as agent and refuses --as.
      """,
    version: version, subcommands: commands + [DemoMCPCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

/// A command group run on its own: a usage error rather than help with exit code 0, so a script
/// such as `tinybouncer rules | jq` cannot succeed on help text.
let missingSubcommand = ValidationError("Missing subcommand")
