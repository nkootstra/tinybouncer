import ControlAPI
import Foundation
import MCP
import Testing
import TinyBouncerClient
import TinyBouncerMCP

/// Against the demo, the blocklist rule beats the browser's allow rule on priority: the
/// structured content is the Control API's answer, and the text says the same for a person.
@Test func explainVerdictAnswersFromThePolicyInForce() async throws {
  let result = try await call(
    "explain_verdict",
    arguments: [
      "codeID": "EXAMPLE123/com.example.browser", "hostname": "ads.tracking.example.net",
      "port": 443,
    ], on: demo)
  #expect(result.isError != true)
  let explanation = try structured(VerdictExplanation.self, in: result)
  #expect(explanation.verdict == .known(.deny))
  #expect(explanation.decidedBy == .known(.rule))
  #expect(explanation.rule?.id == UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000002"))
  #expect(explanation.outranked.map(\.lostOn) == [.known(.priority)])
  #expect(
    text(of: result) == """
      Verdict     deny
      Decided by  rule 6F0C6E2A-0B1D-4B8E-9C11-000000000002, revision 1
      Mode        alert
      Filter      running
      Other rules that cover it, best first:
      ID                                    REV  ACTION  LOST ON
      6F0C6E2A-0B1D-4B8E-9C11-000000000001  1    allow   priority

      """)
}

/// What a newer service sends reaches the agent unchanged as data and marked unknown and escaped
/// as text.
@Test func explainVerdictMarksUnknownValuesAndEscapesThem() async throws {
  let newer = ControlClient(
    transport: CannedTransport(
      reply: #"""
        {"apiVersion":1,"response":{"explanation":{"verdict":"deny","decidedBy":"block list","mode":"alert","filter":"running","outranked":[],"inactive":[{"id":"6F0C6E2A-0B1D-4B8E-9C11-000000000005","revision":1,"action":"deny","inactiveBecause":"snoozed‮"}],"storeIssue":"unreadable"}}}
        """#))
  let result = try await call(
    "explain_verdict", arguments: ["hostname": "example.com", "port": 443], on: newer)
  #expect(result.isError != true)
  let explanation = try structured(VerdictExplanation.self, in: result)
  #expect(explanation.decidedBy == .unknown(.string("block\u{2028}list")))
  let shown = try #require(text(of: result))
  #expect(isEscaped(shown))
  #expect(shown.contains(#"Decided by    unknown: "block\u{2028}list""#))
  #expect(shown.contains(#"unknown: "snoozed\u{202E}""#))
  #expect(shown.contains("Saved policy  not read (unreadable)"))
}

/// The arguments are read as strictly as a request: an unknown key or a `null` is refused before
/// any call, and a connection the service cannot explain is its `invalidRequest`.
@Test(arguments: [
  (
    ["hostname": "example.com", "port": 443, "via": "x"] as [String: Value], "unknown argument via"
  ),
  (["hostname": .null, "port": 443], "argument hostname is null"),
  (["hostname": "example.com", "port": "443"], "argument port has the wrong type"),
  (["codeID": "EXAMPLE123/com.example.app", "port": 443], "Name the far end"),
])
func explainVerdictRefusesBadArguments(arguments: [String: Value], reason: String)
  async throws
{
  let result = try await call("explain_verdict", arguments: arguments, on: demo)
  #expect(result.isError == true)
  #expect(try #require(text(of: result)).contains(reason))
}
