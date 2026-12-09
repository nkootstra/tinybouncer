import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient

/// A command line from a `sh` block in the README that runs `tinybouncer` or `tinybouncer-demo`,
/// by path or through `swift run`, and the exit code it is documented to end with.
private struct ReadmeCommand: CustomStringConvertible {
  var tool: CommandLineTool
  var arguments: [String]
  var exitCode: Int32

  var description: String {
    "\(tool) \(arguments.joined(separator: " ")), expecting exit \(exitCode)"
  }
}

/// Words as a shell splits them for the simple lines the README holds: on whitespace, with
/// '…' and "…" keeping their spaces. Nothing else, so the examples stay simple enough to copy.
private func words(of line: Substring) -> [String] {
  var words: [String] = []
  var word: String?
  var quote: Character?
  for character in line {
    if let open = quote {
      if character == open { quote = nil } else { word!.append(character) }
    } else if character == "'" || character == "\"" {
      quote = character
      word = word ?? ""
    } else if character.isWhitespace {
      if let finished = word { words.append(finished) }
      word = nil
    } else {
      word = (word ?? "") + String(character)
    }
  }
  if let finished = word { words.append(finished) }
  return words
}

/// Lines are run as written, from the repository root, which is where the README says to run
/// them: a relative `--file` is read from there. A line ending in a comment `# exits N` is
/// documented to exit with N, such as 4 for a change filed as a proposal; every other
/// `tinybouncer-demo` line must exit 0, and every `tinybouncer` line 5, as the extension is not
/// running. `mcp` is left out because it serves until standard input closes.
private func readmeCommands() throws -> [ReadmeCommand] {
  let readme = repositoryRoot.appending(path: "README.md")
  var commands: [ReadmeCommand] = []
  var fence: Substring?
  for line in try String(contentsOf: readme, encoding: .utf8).split(separator: "\n") {
    if line.hasPrefix("```") {
      fence = fence == nil ? line : nil
      continue
    }
    guard fence == "```sh" else { continue }
    let parts = line.split(separator: "#", maxSplits: 1)
    var words = words(of: parts.first ?? "")
    if words.starts(with: ["swift", "run"]) {
      words = Array(words.dropFirst(2).drop { $0.hasPrefix("-") })
    }
    let tool: CommandLineTool
    switch words.first?.split(separator: "/").last {
    case "tinybouncer": tool = .tinybouncer
    case "tinybouncer-demo": tool = .demo
    default: continue
    }
    var arguments = Array(words.dropFirst())
    guard arguments.first != "mcp" else { continue }
    for index in arguments.indices.dropFirst()
    where arguments[index - 1] == "--file" || arguments[index].hasSuffix(".tinybouncer-rules") {
      if arguments[index] != "-", !arguments[index].hasPrefix("/") {
        arguments[index] = repositoryRoot.appending(path: arguments[index]).path(
          percentEncoded: false)
      }
    }
    var exitCode: Int32 = tool == .demo ? 0 : 5
    if parts.count == 2 {
      let comment = parts[1].split(whereSeparator: \.isWhitespace)
      if comment.count == 2, comment[0] == "exits", let code = Int32(comment[1]) {
        exitCode = code
      }
    }
    commands.append(ReadmeCommand(tool: tool, arguments: arguments, exitCode: exitCode))
  }
  return commands
}

/// A renamed command or flag in the README fails here instead of on a reader's machine, and so
/// does an example that no longer ends the way the README says. Each `tinybouncer-demo` line gets
/// what the executable makes: a demo service of its own, with the role `--as` asks for.
@Test func readmeExamplesExitAsDocumented() async throws {
  let commands = try readmeCommands()
  #expect(commands.contains { $0.tool == .demo && $0.arguments == ["status"] })
  #expect(commands.contains { $0.tool == .tinybouncer })
  // At least one example files a proposal, so the annotation is exercised.
  #expect(commands.contains { $0.exitCode == 4 })
  for command in commands {
    let shipping: @Sendable (ClientNeed) -> ControlClient = { _ in noExtension }
    let outcome = await invoke(
      command.arguments, tool: command.tool,
      clients: command.tool == .demo ? demoClients : shipping)
    #expect(outcome.exitCode == command.exitCode, "\(command): \(outcome.stderr)")
  }
}

/// The parser above, on the forms the README uses.
@Test(arguments: [
  ("a b  c", ["a", "b", "c"]),
  (#"--why "Not used any more" --dry-run"#, ["--why", "Not used any more", "--dry-run"]),
  ("--notes 'two words'", ["--notes", "two words"]),
  (#"--notes """#, ["--notes", ""]),
])
func readmeLinesSplitLikeAShell(line: String, expected: [String]) {
  #expect(words(of: Substring(line)) == expected)
}
