import ControlAPI
import Foundation

/// A client the system extension serves the Control API to over XPC, named by the signing
/// identifier its build gives it: the `tinybouncer` tool and the MCP server embedded in the app.
/// Each has an endpoint of its own whose requirement names it (`PeerDoor`), so a peer only ever
/// gets the role of the identifier the system checked it against.
public enum ControlPeer: String, CaseIterable, Hashable, Sendable {
  case cli = "com.tinybouncer.cli"
  case mcp = "com.tinybouncer.mcp"

  /// The peer signed with `signingIdentifier`, or nil for any other code, the app included.
  public init?(signingIdentifier: String) {
    self.init(rawValue: signingIdentifier)
  }

  /// The role the extension gives this peer. While it serves only `ControlEndpoint.servedCalls`,
  /// every peer is a `reader`; the MCP server becomes `agent` once its calls are served.
  public var role: CallerRole { .reader }

  public var kind: CallerIdentity.Kind {
    switch self {
    case .cli: .cli
    case .mcp: .mcp
    }
  }

  /// The short name rules and the audit log record for this peer.
  public var name: String {
    switch self {
    case .cli: "tinybouncer"
    case .mcp: "tinybouncer-mcp"
    }
  }

  /// The code-signing requirement a connection from this peer must meet: signed through Apple's
  /// developer program by `teamID`, with this peer's identifier. Nil unless `teamID` is valid.
  public func requirement(teamID: String) -> String? {
    PeerRequirement.text(teamID: teamID, identifier: rawValue)
  }
}

/// How a peer reaches its endpoint in the system extension without the extension looking it up.
///
/// The extension has one Mach service, the one the system registers under `NEMachServiceName`,
/// and XPC checks one code-signing requirement per connection, against the connection's audit
/// token, on every message. So the Mach service is a door: its requirement admits the app and
/// both tools of the same team (`doorRequirement(teamID:)`), and its one call hands out the
/// endpoint of an anonymous listener for the signing identifier the peer names. Each listener
/// requires exactly its own identifier (`requirement(for:teamID:)`). Naming another identifier only
/// gets a peer an endpoint whose requirement it fails, so the name chooses a door and never a
/// role; neither a pid nor a lookup of the peer is ever used.
public enum PeerDoor {
  /// What a door leads to.
  public enum Endpoint: Hashable, Sendable {
    /// The recent flows, for the app.
    case flows
    /// The Control API, for a tool.
    case control(ControlPeer)
  }

  /// The endpoint for the peer that names `signingIdentifier`, or nil for any other name.
  public static func endpoint(forIdentifier signingIdentifier: String) -> Endpoint? {
    if signingIdentifier == PeerRequirement.appIdentifier { return .flows }
    return ControlPeer(signingIdentifier: signingIdentifier).map(Endpoint.control)
  }

  /// The requirement of the Mach service: signed through Apple's developer program by `teamID`,
  /// with the app's or either tool's identifier. Nil unless `teamID` is valid.
  public static func doorRequirement(teamID: String) -> String? {
    guard PeerRequirement.text(teamID: teamID) != nil else { return nil }
    let identifiers = [PeerRequirement.appIdentifier] + ControlPeer.allCases.map(\.rawValue)
    let any = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
    return "anchor apple generic and (\(any)) and certificate leaf[subject.OU] = \"\(teamID)\""
  }

  /// The requirement of `endpoint`'s listener: the same team and exactly its peer's identifier.
  public static func requirement(for endpoint: Endpoint, teamID: String) -> String? {
    switch endpoint {
    case .flows: PeerRequirement.text(teamID: teamID)
    case .control(let peer): peer.requirement(teamID: teamID)
    }
  }
}

/// Which Control API calls the extension's XPC endpoint answers for now: `getVersion` only, so a
/// client can prove it reaches the extension before the policy is served from the store.
public enum ControlEndpoint {
  public static let servedCalls: Set<ControlCall> = [.getVersion]

  /// The largest request this endpoint reads to find its call, the service's own cap
  /// (`PolicyService.maximumRequestSize`); a larger one goes to the service, which refuses it.
  public static let maximumRequestSize = 64 * 1024

  /// The encoded response to send instead of handing `request` to the service, or nil to hand it
  /// over: a request whose call is not in `servedCalls` is answered `unsupportedCall`. Anything
  /// that does not decode goes to the service, which answers it as it answers every request.
  public static func refusal(for request: Data) -> Data? {
    guard request.count <= maximumRequestSize,
      let envelope = try? JSONDecoder().decode(RequestEnvelope.self, from: request),
      !servedCalls.contains(envelope.request.call)
    else { return nil }
    let refusal = ResponseEnvelope(.failure(.unsupportedCall(call: envelope.request.call.rawValue)))
    // Never nil here: that would hand the call to the service. Empty data is an answer the
    // client cannot read.
    return (try? JSONEncoder().encode(refusal)) ?? Data()
  }
}
