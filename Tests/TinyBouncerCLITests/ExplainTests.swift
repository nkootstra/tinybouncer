import ControlAPI
import Foundation
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

// `rules explain`.

/// The demo's high-priority blocklist rule beats the browser's allow rule on priority; the verdict
/// is deny and the command still exits 0.
@Test func explainAgainstTheDemo() async {
  let outcome = await invoke([
    "rules", "explain", "--app", "EXAMPLE123/com.example.browser", "--host",
    "ads.tracking.example.net", "--port", "443",
  ])
  #expect(outcome.exitCode == 0)
  #expect(outcome.stderr.isEmpty)
  #expect(
    outcome.stdout == """
      Verdict     deny
      Decided by  rule 6F0C6E2A-0B1D-4B8E-9C11-000000000002, revision 1
      Mode        alert
      Filter      running

      Other rules that cover it, best first:
      ID                                    REVISION  ACTION  LOST ON
      6F0C6E2A-0B1D-4B8E-9C11-000000000001  1         allow   priority

      """)
}

/// The demo's disabled rule would cover an incoming system connection; no rule in force does.
@Test func explainNamesRulesThatAreNotInForce() async {
  let outcome = await invoke([
    "rules", "explain", "--ip", "2001:db8::5", "--port", "53", "--protocol", "udp",
    "--direction", "in", "--owner", "system",
  ])
  #expect(outcome.exitCode == 0)
  #expect(
    outcome.stdout == """
      Verdict     ask
      Decided by  the mode: no rule in force covers the connection
      Mode        alert
      Filter      running

      Rules that would cover it but are not in force:
      ID                                    REVISION  ACTION  BECAUSE
      6F0C6E2A-0B1D-4B8E-9C11-000000000005  1         deny    disabled

      """)
}

private let anyExplanation = VerdictExplanation(
  verdict: .known(.ask), decidedBy: .known(.mode), mode: .known(.alert),
  filter: .known(.running))

/// Each option sets one key of the connection; an --app starting with / is a path.
@Test(arguments: [
  (
    [
      "--app", "/usr/local/bin/example-sync", "--ip", "192.0.2.7", "--port", "53", "--protocol",
      "udp", "--direction", "in", "--owner", "system",
    ],
    DescribedConnection(
      path: "/usr/local/bin/example-sync", address: InternetAddress("192.0.2.7"), port: 53,
      protocol: .udp, direction: .incoming, owner: .system)
  ),
  (
    ["--app", "EXAMPLE123/com.example.app", "--host", "example.com", "--port", "443"],
    DescribedConnection(
      codeID: CodeID("EXAMPLE123/com.example.app")!, hostname: "example.com", port: 443)
  ),
  (
    ["--host", "example.com", "--ip", "2001:db8::1", "--port", "443"],
    DescribedConnection(
      hostname: "example.com", address: InternetAddress("2001:db8::1"), port: 443)
  ),
])
func explainSendsTheDescribedConnection(arguments: [String], expected: DescribedConnection)
  async throws
{
  let (client, transport) = stub(.success(.explanation(anyExplanation)))
  let outcome = await invoke(["rules", "explain"] + arguments, client: client)
  #expect(outcome.exitCode == 0)
  #expect(try transport.requests == [.explainVerdict(connection: expected)])
}

/// A far end, a port, an address that parses and an app in a form a rule can name are the tool's
/// to ask for; nothing is sent.
@Test(arguments: [
  ["--app", "EXAMPLE123/com.example.app", "--port", "443"],
  ["--app", "TEAMID/com.example.app", "--host", "example.com", "--port", "443"],
  ["--app", "cdhash/0123456789ABCDEF0123456789ABCDEF01234567", "--ip", "192.0.2.7", "--port", "1"],
  ["--app", "com.example.app", "--host", "example.com", "--port", "443"],
  ["--host", "example.com"],
  ["--ip", "example.com", "--port", "443"],
  ["--host", "example.com", "--port", "443", "--protocol", "icmp"],
  ["--host", "example.com", "--port", "443", "--direction", "outgoing"],
])
func explainRefusesAnIncompleteConnection(arguments: [String]) async throws {
  let (client, transport) = stub(.success(.explanation(anyExplanation)))
  let outcome = await invoke(["rules", "explain"] + arguments, client: client)
  #expect(outcome.exitCode == 2)
  #expect(try transport.requests.isEmpty)
}

/// An app given in no form a rule can name is a usage error that spells out every form, whole.
@Test func aRefusedAppNamesTheForms() async throws {
  let (client, transport) = stub(.success(.explanation(anyExplanation)))
  let outcome = await invoke(
    [
      "rules", "explain", "--app", "TEAMID/com.example.app", "--host", "example.com", "--port",
      "443",
    ],
    client: client)
  #expect(outcome.exitCode == 2)
  #expect(
    outcome.stderr.contains(
      "Not a code ID or a path: write \(CodeID.forms), or a path starting with /."))
  #expect(try transport.requests.isEmpty)
}

/// What a newer or degraded service says is shown, unknown values marked and escaped; an ask rule
/// outside alert says why the verdict is the mode's.
@Test func explanationsFromANewerServiceAreShownEscaped() async {
  let explanation = VerdictExplanation(
    verdict: .known(.deny), decidedBy: .known(.rule),
    rule: ExplainedRule(id: demoRuleID(7), revision: 2, action: .ask),
    // Characters JSON leaves as they are, so only the CLI's escaping keeps them off the terminal.
    mode: .unknown(.string("lock\u{2028}down")),
    filter: .unknown(.object(["state": .string("stopping")])),
    outranked: [
      ExplainedRule(
        id: demoRuleID(8), revision: 1, action: .allow,
        lostOn: .unknown(.string("age\u{202E}")))
    ],
    storeIssue: .known(.unreadable))
  let (client, _) = stub(.success(.explanation(explanation)))
  let outcome = await invoke(
    ["rules", "explain", "--host", "example.com", "--port", "443"], client: client)
  #expect(outcome.exitCode == 0)
  #expect(unsafeScalars(in: outcome.stdout).isEmpty)
  #expect(
    outcome.stdout == """
      Verdict       deny
      Decided by    rule 6F0C6E2A-0B1D-4B8E-9C11-000000000007, revision 2
      Mode          unknown: "lock\\u{2028}down"
      Filter        unknown: {"state":"stopping"}
      Saved policy  not read: unreadable
      The rule asks, and outside alert mode an ask rule gets the mode's verdict.
      The saved rules could not be read, so this explains the policy without them.

      Other rules that cover it, best first:
      ID                                    REVISION  ACTION  LOST ON
      6F0C6E2A-0B1D-4B8E-9C11-000000000008  1         allow   unknown: "age\\u{202E}"

      """)

  let unknownSource = VerdictExplanation(
    verdict: .unknown(.string("allowOnce")), decidedBy: .unknown(.string("blocklist")),
    mode: .known(.alert), filter: .known(.running))
  let (other, _) = stub(.success(.explanation(unknownSource)))
  let shown = await invoke(
    ["rules", "explain", "--host", "example.com", "--port", "443"], client: other)
  #expect(shown.exitCode == 0)
  #expect(shown.stdout.contains(#"Verdict     unknown: "allowOnce""#))
  #expect(shown.stdout.contains(#"Decided by  unknown: "blocklist""#))
}

/// `--json` prints the answer as the service sent it.
@Test func explainAsJSON() async throws {
  let outcome = await invoke([
    "rules", "explain", "--app", "EXAMPLE123/com.example.browser", "--host",
    "ads.tracking.example.net", "--port", "443", "--json",
  ])
  #expect(outcome.exitCode == 0)
  let response = try decode(ControlResponse.self, from: outcome.stdout)
  guard case .explanation(let explanation) = response else {
    Issue.record("Not an explanation: \(response)")
    return
  }
  #expect(explanation.verdict == .known(.deny))
  #expect(explanation.rule?.id == demoRuleID(2))
  #expect(explanation.outranked.map(\.lostOn) == [.known(.priority)])
}
