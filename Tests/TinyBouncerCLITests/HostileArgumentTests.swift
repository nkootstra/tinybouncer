import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient

/// Values a wrapper script or an agent could pass on from elsewhere, each of which would act on a
/// terminal or reorder its text if printed raw. A NUL cannot pass through a real argv, but `run`
/// takes Swift strings, so it is tried too.
private let hostileValues = [
  "\u{1B}[2J\u{1B}[31mred", "\u{1B}]0;title\u{07}", "bell\u{07}", "carriage\rreturn",
  "back\u{08}space", "bidi\u{202E}reversed", "line\u{2028}separator", "nul\u{0}byte",
  "csi\u{9B}31m", "del\u{7F}", "\nUsage: a forged line", "\nUsage: a forged line\r", longValue,
]

/// Longer than the service takes as a host, a path or notes, so there it is refused (exit 1).
private let longValue = String(repeating: "\u{1B}[2J", count: 2000)

/// Command lines with `VALUE` where the value goes: options, arguments, subcommand names, flags
/// and file paths, refused by the parser, by a command or by the service, or accepted and shown
/// back.
private let placements: [[String]] = [
  ["VALUE"],
  ["rules", "VALUE"],
  ["status", "--VALUE"],
  ["status", "-VALUE"],
  ["rules", "list", "VALUE"],
  ["rules", "list", "--action", "VALUE"],
  ["rules", "show", "VALUE"],
  ["rules", "explain", "--app", "VALUE", "--port", "443"],
  ["rules", "explain", "--app", "/VALUE", "--host", "example.com", "--port", "443"],
  ["rules", "explain", "--host", "VALUE", "--port", "443"],
  ["rules", "explain", "--ip", "VALUE", "--port", "443"],
  ["rules", "explain", "--host", "example.com", "--port", "VALUE"],
  ["rules", "explain", "--host", "example.com", "--port=VALUE"],
  ["rules", "remove", "VALUE", "--if-revision", "1"],
  ["rules", "update", demoRuleID(1).uuidString, "--if-revision", "VALUE"],
  ["rules", "update", demoRuleID(1).uuidString, "--if-revision", "1", "--notes", "VALUE"],
  ["rules", "add", "--file", "/nonexistent/VALUE"],
  ["rules", "import", "/nonexistent/VALUE"],
  ["rules", "export", "--output", "/nonexistent/VALUE"],
  ["proposals", "list", "--status", "VALUE"],
  ["proposals", "approve", "VALUE"],
  ["mode", "set", "VALUE"],
  ["mode", "set", "silentAllow", "--why", "VALUE"],
  ["filter", "pause", "--minutes", "VALUE"],
  ["audit", "--since", "VALUE"],
  ["audit", "--limit", "VALUE"],
  ["audit", "--actor", "VALUE"],
  ["audit", "--session", "VALUE"],
  ["audit", "--before", "VALUE"],
  ["--as", "VALUE", "status"],
  ["--generate-completion-script", "VALUE"],
  ["help", "VALUE"],
  ["rules", "add", "--help", "VALUE"],
]

private func place(_ value: String, in placement: [String]) -> [String] {
  placement.map { $0.replacingOccurrences(of: "VALUE", with: value) }
}

private func outcome(of arguments: [String], tool: CommandLineTool) async -> Outcome {
  switch tool {
  // The demo makes a fake extension for each run, so no write reaches another test.
  case .demo: await invoke(arguments, tool: tool, clients: demoClients)
  case .tinybouncer: await invoke(arguments, client: noExtension)
  }
}

/// No value reaches standard output or standard error raw, in text or in JSON, from either tool:
/// every control, format or separator character comes out spelled out, and a value with a line
/// feed prints no more lines than a harmless one, so it cannot forge a line of the parser's. The
/// exit code is the one a harmless value in the same place gets.
@Test(arguments: placements, [CommandLineTool.tinybouncer, .demo])
func noArgumentReachesTheTerminalRaw(placement: [String], tool: CommandLineTool) async {
  for json in [[], ["--json"]] {
    let harmless = await outcome(of: place("x", in: placement) + json, tool: tool)
    let harmlessLines = (harmless.stdout + harmless.stderr).split(separator: "\n").count
    for value in hostileValues {
      let hostile = await outcome(of: place(value, in: placement) + json, tool: tool)
      let shown = hostile.stdout + hostile.stderr
      let label = "\(placement) \(json) \(value.prefix(12).debugDescription)"
      #expect(unsafeScalars(in: shown).isEmpty, "\(label)")
      #expect(shown.split(separator: "\n").count <= harmlessLines, "\(label)")
      #expect(
        hostile.exitCode == harmless.exitCode || (value == longValue && hostile.exitCode == 1),
        "\(label)")
    }
  }
}

/// A usage error with no hostile value comes out exactly as the parser writes it.
@Test func aUsageErrorIsThePlainParserText() async {
  let outcome = await invoke(["rules", "list", "--action", "maybe"])
  #expect(outcome.exitCode == 2)
  #expect(outcome.stdout.isEmpty)
  #expect(
    outcome.stderr == """
      Error: The value 'maybe' is invalid for '--action <action>'. Please provide one of 'allow', \
      'deny' or 'ask'.
      Help:  --action <action>  Only rules with this action.
      Usage: tinybouncer rules list [--action <action>] [--origin <origin>] [--enabled] \
      [--disabled] [--json]
        See 'tinybouncer rules list --help' for more information.

      """)
}

/// The help of every command, found by walking the subcommands each help lists, and the
/// completion scripts hold nothing the escaping would change, so they come out byte for byte as
/// the parser writes them.
@Test(arguments: [CommandLineTool.tinybouncer, .demo])
func helpComesOutUnchanged(tool: CommandLineTool) async {
  var commands: [[String]] = [[]]
  var seen = 0
  while seen < commands.count {
    let command = commands[seen]
    seen += 1
    let help = await invoke(command + ["--help"], tool: tool)
    #expect(help.exitCode == 0, "\(command)")
    #expect(!help.stdout.isEmpty && !help.stdout.contains("\\u{"), "\(command)")
    #expect(unsafeScalars(in: help.stdout).isEmpty, "\(command)")
    commands += subcommands(in: help.stdout).map { command + [$0] }
  }
  #expect(commands.count > 15)
  for shell in ["zsh", "bash", "fish"] {
    let script = await invoke(["--generate-completion-script", shell], tool: tool)
    #expect(script.exitCode == 0)
    #expect(!script.stdout.contains("\\u{"), "\(shell)")
    #expect(unsafeScalars(in: script.stdout).isEmpty, "\(shell)")
  }
}

/// The names under SUBCOMMANDS in a help text: each starts a line, indented by two spaces.
private func subcommands(in help: String) -> [String] {
  let lines = help.split(separator: "\n", omittingEmptySubsequences: false)
  guard let start = lines.firstIndex(of: "SUBCOMMANDS:") else { return [] }
  return lines[(start + 1)...].compactMap { line in
    guard line.hasPrefix("  "), let first = line.dropFirst(2).first, first.isLowercase else {
      return nil
    }
    let name = line.dropFirst(2).prefix { $0 != " " }
    return name == "help" ? nil : String(name)
  }
}
