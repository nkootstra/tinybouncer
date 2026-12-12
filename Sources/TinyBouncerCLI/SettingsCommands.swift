import ArgumentParser
import ControlAPI
import TinyBouncerClient
import TinyBouncerCore

struct ModeCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "mode",
    abstract: "Change the mode, which decides what no rule covers.",
    discussion: "`tinybouncer status` shows the mode the firewall is in.",
    subcommands: [SetModeCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

extension OperationMode: ExpressibleByArgument {}

struct SetModeCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "set",
    abstract: "Set the mode, or propose it when it would let more traffic through.",
    discussion: """
      Calls setMode. The modes, from least to most open: silentDeny denies what no rule covers, \
      alert asks a person, alertOnRisk asks a person only about a risky program (unsigned, \
      ad-hoc or not vouched for) and allows any other, silentAllow allows it; in silentDeny \
      and silentAllow an ask rule follows the mode too, and in alertOnRisk it asks only about a \
      risky program. A move toward silentDeny is made at once; any other move is filed as a proposal for a \
      person to approve, with exit code 4. Setting the mode the firewall is in is refused.
      """)

  @Argument(help: "silentDeny, alert, alertOnRisk or silentAllow.")
  var mode: OperationMode

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.setMode(
      mode, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .setMode, output: output)
  }
}

/// Pausing and resuming. No command turns the filter off: the Control API has no call for it.
struct FilterCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "filter",
    abstract: "Pause filtering for a while, or resume it.",
    discussion: """
      `tinybouncer status` shows whether the filter is running or paused, and until when. There \
      is no command that turns the filter off.
      """,
    subcommands: [PauseFilterCommand.self, ResumeFilterCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

struct PauseFilterCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "pause",
    abstract: "Pause filtering, allowing every connection, or propose the pause.",
    discussion: """
      Calls pauseFilter. While paused, every connection is allowed; filtering resumes by itself \
      when the minutes are up. A pause always lets more traffic through, so unless the firewall \
      gives you a person's role it is filed as a proposal, with exit code 4, and its minutes \
      start when a person approves it. Pausing a paused filter sets a new end, sooner or later.
      """)

  @Option(help: "How long to pause, from 1 to 1440 minutes (a day).")
  var minutes: Int

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.pauseFilter(
      minutes: minutes, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .pauseFilter, output: output)
  }
}

struct ResumeFilterCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "resume",
    abstract: "End a pause now.",
    discussion: """
      Calls resumeFilter. Resuming can only take traffic away, so it is made at once. Resuming a \
      filter that is not paused is refused.
      """)

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.resumeFilter(
      rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .resumeFilter, output: output)
  }
}

/// Turning agent access off and on. `tinybouncer status` shows it, as it shows the mode.
struct AgentsCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "agents",
    abstract: "Shut AI agents out of Tiny Bouncer, or let them back in.",
    discussion: """
      Agent access decides whether Tiny Bouncer answers its MCP server, which AI agents use; \
      `tinybouncer status` shows it. While it is off, every call from the MCP server is refused, \
      reads included; this tool is not affected. It decides no connection.
      """,
    subcommands: [AgentsOffCommand.self, AgentsOnCommand.self, AgentsNarrowCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

struct AgentsOffCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "off",
    abstract: "Turn agent access off: refuse every call from the MCP server.",
    discussion: """
      Calls setAgentAccess with off. It only takes agents' access away, so it is made at once. \
      Turning it off when it is off is refused.
      """)

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.setAgentAccess(
      .off, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .setAgentAccess, output: output)
  }
}

struct AgentsOnCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "on",
    abstract: "Turn agent access on, or propose it.",
    discussion: """
      Calls setAgentAccess with on. It lets AI agents use Tiny Bouncer again, so unless the \
      firewall gives you a person's role it is filed as a proposal, with exit code 4. Turning it \
      on when it is on is refused.
      """)

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.setAgentAccess(
      .on, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .setAgentAccess, output: output)
  }
}

/// Whether agents may make a narrow allow on their own. `tinybouncer status` shows it.
struct AgentsNarrowCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "narrow",
    abstract: "Let AI agents allow narrowly on their own, or ask you first again.",
    discussion: """
      When this is on, an allow rule an agent asks for is made at once instead of proposed, but \
      only when it is narrow: one program by code ID, one exact host or one address, one port, \
      tcp or udp, outgoing, ending within an hour, and no enabled deny or ask rule may \
      cover that connection. Everything else an agent asks for still waits for a person. It is off by \
      default; `tinybouncer status` shows it.
      """,
    subcommands: [AgentsNarrowOffCommand.self, AgentsNarrowOnCommand.self])

  func run() throws {
    throw missingSubcommand
  }
}

struct AgentsNarrowOffCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "off",
    abstract: "Make every allow an agent asks for wait for a person.",
    discussion: """
      Calls setAgentNarrowAllow with off. It only takes agents' power away, so it is made at \
      once. Turning it off when it is off is refused.
      """)

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.setAgentNarrowAllow(
      .off, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .setAgentNarrowAllow, output: output)
  }
}

struct AgentsNarrowOnCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "on",
    abstract: "Let agents allow narrowly on their own, or propose it.",
    discussion: """
      Calls setAgentNarrowAllow with on. It gives agents power, so unless the firewall gives you \
      a person's role it is filed as a proposal, with exit code 4. Turning it on when it is on \
      is refused.
      """)

  @OptionGroup var change: ChangeOptions
  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let outcome = try await client.setAgentNarrowAllow(
      .on, rationale: change.rationale, dryRun: change.dryRun)
    return try ChangeText.show(outcome, of: .setAgentNarrowAllow, output: output)
  }
}
