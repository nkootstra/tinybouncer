import ControlAPI
import ExtensionLogic
import Foundation
import Testing
import TinyBouncerService

@Test(
  arguments: [
    ("com.tinybouncer.cli", ControlPeer.cli),
    ("com.tinybouncer.mcp", .mcp),
    ("com.tinybouncer.app", nil),
    ("com.tinybouncer.app.extension", nil),
    ("com.tinybouncer.cli.extra", nil),
    ("COM.TINYBOUNCER.CLI", nil),
    ("tinybouncer", nil),
    ("", nil),
  ] as [(String, ControlPeer?)])
func onlyTheEmbeddedToolsAreControlPeers(identifier: String, peer: ControlPeer?) {
  #expect(ControlPeer(signingIdentifier: identifier) == peer)
}

/// Every peer is a reader while only getVersion is served; none gets a role that writes.
@Test(arguments: ControlPeer.allCases)
func everyPeerIsAReaderWithItsOwnKindAndName(peer: ControlPeer) {
  #expect(peer.role == .reader)
  #expect(peer.kind == (peer == .cli ? .cli : .mcp))
  #expect(peer.name == (peer == .cli ? "tinybouncer" : "tinybouncer-mcp"))
}

@Test func eachPeerIsCheckedAgainstItsOwnIdentifierAndTheTeam() {
  #expect(
    ControlPeer.cli.requirement(teamID: "ABCDE12345")
      == #"anchor apple generic and identifier "com.tinybouncer.cli""#
      + #" and certificate leaf[subject.OU] = "ABCDE12345""#)
  #expect(
    ControlPeer.mcp.requirement(teamID: "ABCDE12345")?.contains(#""com.tinybouncer.mcp""#) == true)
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

@Test(
  arguments: [
    ("com.tinybouncer.app", PeerDoor.Endpoint.flows),
    ("com.tinybouncer.cli", .control(.cli)),
    ("com.tinybouncer.mcp", .control(.mcp)),
    ("com.tinybouncer.app.extension", nil),
    ("com.tinybouncer.cli ", nil),
    ("", nil),
  ] as [(String, PeerDoor.Endpoint?)])
func eachNameLeadsToItsOwnEndpoint(identifier: String, endpoint: PeerDoor.Endpoint?) {
  #expect(PeerDoor.endpoint(forIdentifier: identifier) == endpoint)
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
  for peer in ControlPeer.allCases {
    #expect(
      PeerDoor.requirement(for: .control(peer), teamID: "ABCDE12345")
        == peer.requirement(teamID: "ABCDE12345"))
  }
}
