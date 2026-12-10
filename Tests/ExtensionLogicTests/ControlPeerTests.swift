import ControlAPI
import ExtensionLogic
import Foundation
import Testing
import TinyBouncerService

@Test(
  arguments: [
    ("com.tinybouncer.app", ControlPeer.app),
    ("com.tinybouncer.cli", .cli),
    ("com.tinybouncer.mcp", .mcp),
    ("com.tinybouncer.app.extension", nil),
    ("com.tinybouncer.cli.extra", nil),
    ("COM.TINYBOUNCER.CLI", nil),
    ("tinybouncer", nil),
    ("", nil),
  ] as [(String, ControlPeer?)])
func onlyTheAppAndTheEmbeddedToolsArePeers(identifier: String, peer: ControlPeer?) {
  #expect(ControlPeer(signingIdentifier: identifier) == peer)
}

/// The whole table: what each signing identifier may ask to be served as, and what that gives.
/// The command line's `operator` is provisional, as `ControlPeer.ceiling` says.
@Test func eachPeerGetsOnlyTheGrantsInTheTable() {
  let table = ControlGrant.all.map { grant in
    [
      grant.peer.rawValue, grant.access.rawValue, grant.role.rawValue, grant.kind.rawValue,
      grant.name,
    ]
  }
  #expect(
    table == [
      ["com.tinybouncer.app", "app", "admin", "app", "Tiny Bouncer"],
      ["com.tinybouncer.cli", "command", "operator", "cli", "tinybouncer"],
      ["com.tinybouncer.cli", "mcp", "agent", "mcp", "tinybouncer mcp"],
      ["com.tinybouncer.mcp", "mcp", "agent", "mcp", "tinybouncer-mcp"],
    ])
  #expect(Set(ControlGrant.all.map(\.label)).count == ControlGrant.all.count)
}

/// A peer may ask for less than its signature allows, never more: whatever a peer asks for, a
/// grant it gets is its own and at or below its ceiling, and its own access is always served.
@Test(arguments: ControlPeer.allCases)
func noPeerIsServedAboveItsCeiling(peer: ControlPeer) {
  for access in ControlAccess.allCases {
    guard let grant = ControlGrant(signingIdentifier: peer.rawValue, access: access.rawValue)
    else { continue }
    #expect(grant.role <= peer.ceiling)
    #expect(grant.peer == peer && grant.access == access)
  }
  let own = ControlGrant(signingIdentifier: peer.rawValue, access: peer.ownAccess.rawValue)
  #expect(own?.role == peer.ceiling)
}

extension ControlPeer {
  fileprivate var ownAccess: ControlAccess {
    switch self {
    case .app: .app
    case .cli: .command
    case .mcp: .mcpServer
    }
  }
}

@Test(
  arguments: [
    ("com.tinybouncer.mcp", "command"),
    ("com.tinybouncer.mcp", "app"),
    ("com.tinybouncer.cli", "app"),
    ("com.tinybouncer.app", "command"),
    ("com.tinybouncer.app", "mcp"),
    ("com.tinybouncer.cli", "admin"),
    ("com.tinybouncer.cli", "Command"),
    ("com.tinybouncer.cli", ""),
    ("com.tinybouncer.app.extension", "app"),
    ("", "mcp"),
  ])
func anAccessAPeerMayNotHaveGetsNothing(identifier: String, access: String) {
  #expect(ControlGrant(signingIdentifier: identifier, access: access) == nil)
  #expect(PeerDoor.controlEndpoint(forIdentifier: identifier, access: access) == nil)
}

/// What the host records for a connection: the grant's kind and name, the session it gave, the
/// signature the requirement checked and what the audit token says; nothing from the peer.
@Test func theIdentityComesFromTheGrantAndTheConnection() throws {
  let grant = try #require(ControlGrant(signingIdentifier: "com.tinybouncer.cli", access: "mcp"))
  let session = UUID()
  let user = CallerIdentity.User(id: 501, name: "someone")
  #expect(
    grant.identity(session: session, teamID: "ABCDE12345", user: user, pid: 4242)
      == CallerIdentity(
        kind: .mcp, name: "tinybouncer mcp", session: session, user: user,
        code: CallerIdentity.Code(
          codeID: "ABCDE12345/com.tinybouncer.cli", signingID: "com.tinybouncer.cli",
          teamID: "ABCDE12345"),
        observed: CallerIdentity.Observed(pid: 4242)))
}

/// `tinybouncer mcp` is the MCP server as far as the service goes: with agent access off it gets
/// `agentAccessOff` like `tinybouncer-mcp`, while a command of the same executable is answered.
@Test func theCommandLineServingMCPIsShutOutWithAgentAccessOff() async throws {
  let service = PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, agentAccess: .off, extensionHealth: .healthy,
      productVersion: "1"))
  func status(_ identifier: String, _ access: String) async throws -> ResponseEnvelope {
    let grant = try #require(ControlGrant(signingIdentifier: identifier, access: access))
    let caller = Caller(
      role: grant.role,
      identity: grant.identity(session: UUID(), teamID: "ABCDE12345", user: nil, pid: 1))
    let request = try JSONEncoder().encode(RequestEnvelope(.getStatus))
    return try JSONDecoder().decode(
      ResponseEnvelope.self, from: await service.handle(request, caller: caller))
  }
  #expect(try await status("com.tinybouncer.cli", "mcp").result == .failure(.agentAccessOff))
  #expect(try await status("com.tinybouncer.mcp", "mcp").result == .failure(.agentAccessOff))
  for (identifier, access) in [("com.tinybouncer.cli", "command"), ("com.tinybouncer.app", "app")] {
    guard case .success = try await status(identifier, access).result else {
      Issue.record("\(access) was shut out")
      continue
    }
  }
}

@Test func eachPeerIsCheckedAgainstItsOwnIdentifierAndTheTeam() {
  #expect(
    ControlPeer.cli.requirement(teamID: "ABCDE12345")
      == #"anchor apple generic and identifier "com.tinybouncer.cli""#
      + #" and certificate leaf[subject.OU] = "ABCDE12345""#)
  #expect(
    ControlPeer.mcp.requirement(teamID: "ABCDE12345")?.contains(#""com.tinybouncer.mcp""#) == true)
  #expect(
    ControlPeer.app.requirement(teamID: "ABCDE12345")
      == PeerRequirement.text(teamID: "ABCDE12345"))
  #expect(ControlPeer.cli.requirement(teamID: "") == nil)
  #expect(ControlPeer.cli.requirement(teamID: "ABCDE1234\"") == nil)
}

@Test func theEndpointReadsNoMoreThanTheServiceDoes() {
  #expect(ControlEndpoint.maximumRequestSize == PolicyService.maximumRequestSize)
}

private func encoded(_ request: ControlRequest) throws -> Data {
  try JSONEncoder().encode(RequestEnvelope(request))
}

@Test func getVersionGoesToTheService() throws {
  #expect(ControlEndpoint.refusal(for: try encoded(.getVersion)) == nil)
}

/// Every other call is answered here and never reaches the service, reads included.
@Test(arguments: [
  ControlRequest.getStatus, .getCapabilities, .listRules(RuleQuery()), .setMode(.silentAllow),
])
func everyOtherCallIsUnsupported(request: ControlRequest) throws {
  let refusal = try #require(ControlEndpoint.refusal(for: try encoded(request)))
  let answer = try JSONDecoder().decode(ResponseEnvelope.self, from: refusal)
  #expect(answer.result == .failure(.unsupportedCall(call: request.call.rawValue)))
}

/// What does not decode goes to the service, which refuses it the way it refuses every such
/// request; it can never be answered as a served call.
@Test(arguments: [
  Data("not json".utf8),
  Data(#"{"apiVersion": 2, "request": {"getVersion": {}}}"#.utf8),
  Data(count: PolicyService.maximumRequestSize + 1),
])
func whatDoesNotDecodeIsLeftToTheService(request: Data) async throws {
  #expect(ControlEndpoint.refusal(for: request) == nil)
  let service = PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0"))
  let caller = Caller(
    role: .reader, identity: CallerIdentity(kind: .cli, name: "tinybouncer", session: UUID()))
  let answer = try JSONDecoder().decode(
    ResponseEnvelope.self, from: await service.handle(request, caller: caller))
  guard case .failure = answer.result else {
    Issue.record("answered \(answer.result)")
    return
  }
}

/// The recent flows go to the app alone; the Control API to an identifier and an access in the
/// table.
@Test(
  arguments: [
    ("com.tinybouncer.app", nil, PeerDoor.Endpoint.flows),
    ("com.tinybouncer.cli", nil, nil),
    ("com.tinybouncer.mcp", nil, nil),
    ("com.tinybouncer.app", "app", .control(ControlGrant.all[0])),
    ("com.tinybouncer.cli", "command", .control(ControlGrant.all[1])),
    ("com.tinybouncer.cli", "mcp", .control(ControlGrant.all[2])),
    ("com.tinybouncer.mcp", "mcp", .control(ControlGrant.all[3])),
    ("com.tinybouncer.app.extension", nil, nil),
    ("com.tinybouncer.cli ", "command", nil),
    ("", nil, nil),
  ] as [(String, String?, PeerDoor.Endpoint?)])
func eachNameLeadsToItsOwnEndpoint(
  identifier: String, access: String?, endpoint: PeerDoor.Endpoint?
) {
  if let access {
    #expect(PeerDoor.controlEndpoint(forIdentifier: identifier, access: access) == endpoint)
  } else {
    #expect(PeerDoor.endpoint(forIdentifier: identifier) == endpoint)
  }
}

/// The door admits only the team's app and tools; each endpoint only the one it is for, so naming
/// another identifier at the door never gets a peer past the endpoint.
@Test func theDoorAdmitsTheTeamAndEachEndpointItsOwnPeer() {
  #expect(
    PeerDoor.doorRequirement(teamID: "ABCDE12345")
      == #"anchor apple generic and (identifier "com.tinybouncer.app" or identifier "com.tinybouncer.cli""#
      + #" or identifier "com.tinybouncer.mcp") and certificate leaf[subject.OU] = "ABCDE12345""#)
  #expect(PeerDoor.doorRequirement(teamID: "ABCDE1234\"") == nil)
  #expect(
    PeerDoor.requirement(for: .flows, teamID: "ABCDE12345")
      == PeerRequirement.text(teamID: "ABCDE12345"))
  for grant in ControlGrant.all {
    #expect(
      PeerDoor.requirement(for: .control(grant), teamID: "ABCDE12345")
        == grant.peer.requirement(teamID: "ABCDE12345"))
  }
}
