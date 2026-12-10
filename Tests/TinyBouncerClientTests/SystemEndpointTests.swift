import ControlAPI
import ExtensionLogic
import Foundation
import Synchronization
import Testing
import TinyBouncerClient

private let inApp = "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer"

/// Only a team-signed embedded tool connects; a SwiftPM build has no team, and a tool outside an
/// app bundle, or code with another identifier, such as the test runner, never connects.
@Test(
  arguments: [
    ("ABCDE12345", "com.tinybouncer.cli", inApp, "ABCDE12345.com.tinybouncer.extension"),
    (
      "ABCDE12345", "com.tinybouncer.mcp",
      "/Users/x/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp",
      "ABCDE12345.com.tinybouncer.extension"
    ),
    (nil, "com.tinybouncer.cli", inApp, nil),
    ("", "com.tinybouncer.cli", inApp, nil),
    ("abcde12345", "com.tinybouncer.cli", inApp, nil),
    ("ABCDE12345", "tinybouncer-5555494473ab", inApp, nil),
    ("ABCDE12345", "com.apple.xctest", inApp, nil),
    ("ABCDE12345", "com.tinybouncer.app", inApp, nil),
    ("ABCDE12345", nil, inApp, nil),
    ("ABCDE12345", "com.tinybouncer.cli", "/usr/local/bin/tinybouncer", nil),
    ("ABCDE12345", "com.tinybouncer.cli", "/repo/.build/debug/tinybouncer", nil),
    ("ABCDE12345", "com.tinybouncer.cli", "/Tiny Bouncer.app/Contents/Helpers/tinybouncer", nil),
    ("ABCDE12345", "com.tinybouncer.cli", "/.app/Contents/MacOS/tinybouncer", nil),
    ("ABCDE12345", "com.tinybouncer.cli", "/Tiny Bouncer.app/Contents/MacOS/", nil),
    ("ABCDE12345", "com.tinybouncer.cli", "Tiny Bouncer.app/Contents/MacOS/tinybouncer", nil),
    ("ABCDE12345", "com.tinybouncer.cli", nil, nil),
  ] as [(String?, String?, String?, String?)])
func onlyAnEmbeddedTeamSignedToolConnects(
  teamID: String?, identifier: String?, path: String?, name: String?
) {
  #expect(
    SystemEndpoint.machServiceName(
      teamID: teamID, signingIdentifier: identifier, executablePath: path) == name)
}

@Test func theToolRequiresTheExtensionOfItsOwnTeam() {
  #expect(
    SystemEndpoint.extensionRequirement(teamID: "ABCDE12345")
      == #"anchor apple generic and identifier "com.tinybouncer.app.extension""#
      + #" and certificate leaf[subject.OU] = "ABCDE12345""#)
  #expect(SystemEndpoint.extensionRequirement(teamID: "ABCDE1234\"") == nil)
}

/// The client and the extension agree on the service name, the tools and the calls served.
@Test func theClientAndTheExtensionAgree() {
  #expect(SystemEndpoint.machServiceSuffix == PeerRequirement.machServiceSuffix)
  #expect(
    SystemEndpoint.signingIdentifiers
      == Set(ControlPeer.allCases.filter { $0 != .app }.map(\.rawValue)))
  #expect(SystemEndpoint.servedCalls == ControlEndpoint.servedCalls)
}

/// Each tool asks for the access of what it runs as, and the extension serves exactly that: a
/// command of `tinybouncer` as `operator`, and an MCP server, `tinybouncer mcp` included, as an
/// agent of the MCP server's kind. `tinybouncer-mcp` asking for a command gets nothing.
@Test(
  arguments: [
    ("com.tinybouncer.cli", CallerKind.cli, CallerRole.operator, CallerIdentity.Kind.cli),
    ("com.tinybouncer.cli", .mcp, .agent, .mcp),
    ("com.tinybouncer.mcp", .mcp, .agent, .mcp),
  ])
func eachToolAsksForWhatItRunsAs(
  identifier: String, kind: CallerKind, role: CallerRole, identityKind: CallerIdentity.Kind
) throws {
  let grant = try #require(
    ControlGrant(signingIdentifier: identifier, access: SystemEndpoint.access(for: kind)))
  #expect(grant.role == role)
  #expect(grant.kind == identityKind)
}

@Test func theMCPServerCannotAskForTheCommandLinesRole() {
  #expect(
    ControlGrant(
      signingIdentifier: "com.tinybouncer.mcp", access: SystemEndpoint.access(for: .cli)) == nil)
}

private final class Recorder: ControlTransport {
  let sent = Mutex<[Data]>([])

  func send(_ request: Data) async throws(ControlError) -> Data {
    sent.withLock { $0.append(request) }
    return
      (try? JSONEncoder().encode(
        ResponseEnvelope(.success(.version(ServiceVersion(productVersion: "0.1.0")))))) ?? Data()
  }
}

/// getVersion is sent; any other call fails as it did before, without reaching the extension.
@Test func onlyTheServedCallsAreSent() async throws {
  let recorder = Recorder()
  let client = ControlClient(transport: OnlyCallsTransport([.getVersion], to: recorder))
  #expect(try await client.version().productVersion == "0.1.0")
  await #expect(throws: ControlError.unavailable) { try await client.status() }
  await #expect(throws: ControlError.unavailable) { try await client.capabilities() }
  #expect(recorder.sent.withLock { $0.count } == 1)
}
