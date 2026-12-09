import ControlAPI
import FakeExtension
import Foundation
import Synchronization
import Testing
import TinyBouncerCLI
import TinyBouncerClient

// `tinybouncer-demo --as <role>`: the demo tool only, never `mcp`.

private let proposalID = "6F0C6E2A-0B1D-4B8E-9C11-000000000101"
private let denyAds = repositoryRoot.appending(path: "docs/examples/deny-ads.json")
  .path(percentEncoded: false)
private let allowUpdater = repositoryRoot.appending(path: "docs/examples/allow-updater.json")
  .path(percentEncoded: false)

/// Runs `arguments` with `tool`, recording every client asked for and whether MCP was served.
private func invokeRecording(_ arguments: [String], tool: CommandLineTool) async -> (
  Outcome, needs: [ClientNeed], servedMCP: Bool
) {
  let needs = Mutex<[ClientNeed]>([])
  let served = Mutex(false)
  let stdout = Capture()
  let stderr = Capture()
  let console = Console(
    isTerminal: true, standardOutput: stdout.append, standardError: stderr.append)
  let code = await run(
    arguments: arguments, console: console, tool: tool,
    client: { need in
      needs.withLock { $0.append(need) }
      return demoClients(need)
    },
    serveMCP: { _ in
      served.withLock { $0 = true }
      return 0
    })
  return (
    Outcome(exitCode: code, stdout: stdout.text, stderr: stderr.text), needs.withLock { $0 },
    served.withLock { $0 }
  )
}

/// The shipping tool has no `--as`: the role is the system extension's to decide, so the flag is
/// a usage error wherever it appears, and no client is made.
@Test(arguments: [
  ["--as", "editor", "rules", "list"], ["--as=editor", "status"],
  ["rules", "list", "--as", "editor"], ["--as", "editor", "mcp"],
  ["--as", "admin", "proposals", "approve", proposalID],
])
func theShippingToolRefusesAs(arguments: [String]) async {
  let (outcome, needs, servedMCP) = await invokeRecording(arguments, tool: .tinybouncer)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stdout.isEmpty)
  #expect(outcome.stderr.contains("Usage: tinybouncer"))
  #expect(!outcome.stderr.contains("tinybouncer-demo"))
  #expect(needs.isEmpty)
  #expect(!servedMCP)
}

/// `--as` never reaches the MCP server, which always runs as agent: with `mcp` it is a usage
/// error, and nothing is served.
@Test(arguments: [["--as", "agent", "mcp"], ["--as=editor", "mcp"], ["--as", "reader", "mcp"]])
func theDemoRefusesAsWithMCP(arguments: [String]) async {
  let (outcome, needs, servedMCP) = await invokeRecording(arguments, tool: .demo)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stderr.contains("--as does not apply to mcp"))
  #expect(outcome.stderr.contains("Usage: tinybouncer-demo [--as <role>] <subcommand>"))
  #expect(needs.isEmpty)
  #expect(!servedMCP)
}

@Test func theDemoServesMCPAsAgentWithoutAs() async {
  let (outcome, needs, servedMCP) = await invokeRecording(["mcp"], tool: .demo)
  #expect(outcome.exitCode == 0)
  #expect(needs == [ClientNeed(kind: .mcp)])
  #expect(servedMCP)
}

@Test(arguments: [
  ["--as"], ["--as", "root", "status"], ["--as=", "status"], ["--as", "Editor", "status"],
  ["--as", "status"], ["status", "--as", "editor"], ["--as", "editor"],
])
func theDemoRefusesABadAs(arguments: [String]) async {
  let (outcome, needs, _) = await invokeRecording(arguments, tool: .demo)
  #expect(outcome.exitCode == 2)
  #expect(outcome.stdout.isEmpty)
  #expect(outcome.stderr.contains("Usage: tinybouncer-demo"))
  #expect(needs.isEmpty)
}

/// Each role meets the same gate as it would from the real extension: a person's role decides
/// proposals and makes widening changes; a reader writes nothing.
@Test(arguments: [
  (["--as", "editor", "proposals", "approve", proposalID], 0, "is approved now. Rules it changed"),
  (["--as=admin", "proposals", "reject", proposalID], 0, "is rejected now. Nothing was changed"),
  (["--as", "operator", "proposals", "approve", proposalID], 3, "needs the editor role"),
  (["proposals", "approve", proposalID], 3, "needs the editor role"),
  (["--as", "reader", "rules", "add", "--file", denyAds], 3, "needs the agent role"),
  (["--as", "reader", "rules", "list", "--origin", "agent"], 0, "example-sync"),
  (["--as", "editor", "rules", "add", "--file", allowUpdater], 0, "Added rule"),
  (["--as", "agent", "rules", "add", "--file", allowUpdater], 4, "Proposed"),
  (
    ["--as", "editor", "rules", "remove", demoRuleID(2).uuidString, "--if-revision", "1"], 0,
    "Removed rule"
  ),
])
func theDemoActsWithTheRoleAsked(arguments: [String], exitCode: Int32, text: String) async {
  let (outcome, needs, _) = await invokeRecording(arguments, tool: .demo)
  #expect(outcome.exitCode == exitCode)
  #expect((exitCode == 0 || exitCode == 4 ? outcome.stdout : outcome.stderr).contains(text))
  #expect(needs.map(\.kind) == [.cli])
}

/// The demo's help names the flag and says where the real role comes from; the shipping tool's
/// help does not mention it.
@Test func onlyTheDemosHelpNamesAs() async {
  let demoHelp = await invoke(["--help"], tool: .demo)
  let words = demoHelp.stdout.split(whereSeparator: \.isWhitespace).joined(separator: " ")
  #expect(words.contains("--as reader|agent|operator|editor|admin"))
  #expect(words.contains("Only this demo tool has --as"))
  #expect(words.contains("the real role comes from the Tiny Bouncer system extension"))
  #expect(words.contains("mcp always runs as agent"))
  let shipping = await invoke(["--help"])
  #expect(!shipping.stdout.contains("--as"))
}
