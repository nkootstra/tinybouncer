import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

// How the commands show built-in rules.

private let builtInID = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-0000000000B1")!

/// A fictional table of one rule, in a service of its own.
private func service(as role: CallerRole? = nil) -> ControlClient {
  let table = BuiltInRules(
    version: 1,
    table: [
      BuiltInRule(
        id: builtInID,
        definition: RuleDefinition(
          process: .codeID(CodeID("apple/org.example.resolver")!), owner: .anyone, remote: .any,
          ports: .only([PortRange(53)]), protocol: .udp, direction: .outgoing, action: .allow,
          priority: .high),
        notes: "Lets the system look up names.")
    ])
  let state = PolicyState(
    rules: [], builtIn: table, filter: .running, mode: .alert, extensionHealth: .healthy,
    productVersion: "0.0.0-fake")
  return .fake(.cli, role: role, state: state)
}

/// The list marks the rule `built in`, the origin filter takes `builtIn`, and the detail shows no
/// creation date, which a rule that ships with the product does not have.
@Test func builtInRulesAreMarked() async {
  let client = service()
  let list = await invoke(["rules", "list"], client: client)
  #expect(list.exitCode == 0)
  #expect(
    list.stdout == """
      ID                                    ACTION  PRIORITY  STATE   PROCESS                     REMOTE  TRAFFIC     ORIGIN    NOTES
      6F0C6E2A-0B1D-4B8E-9C11-0000000000B1  allow   high      active  apple/org.example.resolver  any     udp out 53  built in  Lets the system look up names.

      """)
  let only = await invoke(["rules", "list", "--origin", "builtIn"], client: client)
  #expect(only.stdout == list.stdout)
  let none = await invoke(["rules", "list", "--origin", "user"], client: client)
  #expect(none.stdout == "No rules.\n")

  let detail = await invoke(["rules", "show", builtInID.uuidString], client: client)
  #expect(detail.exitCode == 0)
  #expect(detail.stdout.contains("Origin      built in\nCreated by  Tiny Bouncer\nNotes"))
  #expect(!detail.stdout.contains("Created at"))
  #expect(detail.stdout.contains("Revision    1"))
}

/// A built-in rule cannot be removed, and the person's tool says so; switching it off is for an
/// editor, so the command line, which is an operator, is refused with the permission exit code.
@Test func onlyTheSwitchIsOfferedAndItNeedsAnEditor() async {
  let remove = await invoke(
    ["rules", "remove", builtInID.uuidString, "--if-revision", "1"], client: service(as: .editor))
  #expect(remove.exitCode == 1)
  #expect(remove.stderr.contains("a built-in rule cannot be removed or rewritten"))
  let off = await invoke(
    ["rules", "update", builtInID.uuidString, "--if-revision", "1", "--disable"],
    client: service())
  #expect(off.exitCode == 3)
  let editorOff = await invoke(
    ["rules", "update", builtInID.uuidString, "--if-revision", "1", "--disable"],
    client: service(as: .editor))
  #expect(editorOff.exitCode == 0)
  #expect(editorOff.stdout.contains("disabled"))
}

/// An export holds no built-in rule and says how many it left out, on standard error when the file
/// goes to standard output.
@Test func exportSaysHowManyBuiltInRulesItLeftOut() async {
  let outcome = await invoke(["rules", "export"], client: service())
  #expect(outcome.exitCode == 0)
  #expect(outcome.stderr == "Left out 1 rule built in, which every Tiny Bouncer has already.\n")
  #expect(!outcome.stdout.contains("apple/org.example.resolver"))
  let demoOutcome = await invoke(["rules", "export"])
  #expect(!demoOutcome.stderr.contains("built in"))
}
