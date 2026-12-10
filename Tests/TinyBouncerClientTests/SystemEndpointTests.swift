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

/// The app connects only with its own identifier, and only as the app: a tool's identifier is not
/// let through the app's route, nor the app's through the tools'.
@Test(
  arguments: [
    ("com.tinybouncer.app", inAppBundle, ["com.tinybouncer.app"], true),
    ("com.tinybouncer.cli", inAppBundle, ["com.tinybouncer.app"], false),
    ("com.tinybouncer.mcp", inAppBundle, ["com.tinybouncer.app"], false),
    ("com.tinybouncer.app", inAppBundle, nil, false),
    ("com.tinybouncer.app", "/repo/DerivedData/Tiny Bouncer", ["com.tinybouncer.app"], false),
  ] as [(String, String, Set<String>?, Bool)])
func onlyTheTeamSignedAppConnectsAsTheApp(
  identifier: String, path: String, allowed: Set<String>?, connects: Bool
) {
  let name = SystemEndpoint.machServiceName(
    teamID: "ABCDE12345", signingIdentifier: identifier, executablePath: path,
    allowed: allowed ?? SystemEndpoint.signingIdentifiers)
  #expect((name == "ABCDE12345.com.tinybouncer.extension") == connects)
  #expect(connects || name == nil)
}

private let inAppBundle = "/Applications/Tiny Bouncer.app/Contents/MacOS/Tiny Bouncer"

/// What the app asks for is served only to the app's identifier, as `admin` of kind `app`: the
/// role comes from the extension's table, and a tool naming the app's access gets nothing.
@Test func theAppAsksForTheAppsAccess() throws {
  let grant = try #require(
    ControlGrant(
      signingIdentifier: SystemEndpoint.appIdentifier, access: SystemEndpoint.appAccess))
  #expect(grant.role == .admin)
  #expect(grant.kind == .app)
  for tool in SystemEndpoint.signingIdentifiers {
    #expect(ControlGrant(signingIdentifier: tool, access: SystemEndpoint.appAccess) == nil)
  }
}

/// The test runner is not the app, so it gets no app client and sends nothing to an extension
/// running on this Mac.
@Test func theTestRunnerGetsNoAppClient() {
  #expect(ControlClient.app() == nil)
}

@Test func theToolRequiresTheExtensionOfItsOwnTeam() {
  #expect(
    SystemEndpoint.extensionRequirement(teamID: "ABCDE12345")
      == #"anchor apple generic and identifier "com.tinybouncer.app.extension""#
      + #" and certificate leaf[subject.OU] = "ABCDE12345""#)
  #expect(SystemEndpoint.extensionRequirement(teamID: "ABCDE1234\"") == nil)
}

/// The client and the extension agree on the service name and the tools.
@Test func theClientAndTheExtensionAgree() {
  #expect(SystemEndpoint.machServiceSuffix == PeerRequirement.machServiceSuffix)
  #expect(
    SystemEndpoint.signingIdentifiers
      == Set(ControlPeer.allCases.filter { $0 != .app }.map(\.rawValue)))
  #expect(SystemEndpoint.appIdentifier == ControlPeer.app.rawValue)
  #expect(SystemEndpoint.appAccess == ControlAccess.app.rawValue)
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
