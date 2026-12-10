import ControlAPI
import Foundation

/// Code the system extension serves the Control API to over XPC, named by the signing identifier
/// its build gives it: the development app, and the `tinybouncer` tool and the MCP server the app
/// embeds. Each grant it may ask for has an endpoint of its own whose requirement names exactly
/// this identifier (`PeerDoor`), so a peer only ever gets a grant of the identifier the system
/// checked it against.
public enum ControlPeer: String, CaseIterable, Hashable, Sendable {
  case app = "com.tinybouncer.app"
  case cli = "com.tinybouncer.cli"
  case mcp = "com.tinybouncer.mcp"

  /// The peer signed with `signingIdentifier`, or nil for any other code.
  public init?(signingIdentifier: String) {
    self.init(rawValue: signingIdentifier)
  }

  /// The highest role this peer can be served as: what it gets when it asks for its own access.
  public var ceiling: CallerRole {
    switch self {
    case .app: .admin
    // Provisional: whether the command line may approve proposals is not decided yet. `operator`
    // cannot: approving and rejecting need `editor`, and every widening change it asks for,
    // turning agent access on included, is filed as a proposal for a person.
    case .cli: .operator
    case .mcp: .agent
    }
  }

  /// The code-signing requirement a connection from this peer must meet: signed through Apple's
  /// developer program by `teamID`, with this peer's identifier. Nil unless `teamID` is valid.
  public func requirement(teamID: String) -> String? {
    PeerRequirement.text(teamID: teamID, identifier: rawValue)
  }
}

/// What a client asks the extension to serve it as. It names a role, a kind and a name the audit
/// log records, never more than its peer may have: a client may always ask for less than its
/// signature allows, as `tinybouncer mcp` does, so that the MCP server it serves is an agent,
/// switched off with agent access, and never inherits the command line's role.
public enum ControlAccess: String, CaseIterable, Hashable, Sendable {
  /// The app, run by a person: `admin`.
  case app
  /// A `tinybouncer` command, run by a person or a script: `operator`.
  case command
  /// An MCP server, run by an agent: `agent`, with the MCP server's kind, so agent access
  /// switches it off.
  case mcpServer = "mcp"

  public var role: CallerRole {
    switch self {
    case .app: .admin
    case .command: .operator
    case .mcpServer: .agent
    }
  }

  public var kind: CallerIdentity.Kind {
    switch self {
    case .app: .app
    case .command: .cli
    case .mcpServer: .mcp
    }
  }
}

/// One way the extension serves the Control API: a peer, as one access it may ask for. The
/// grants are a closed table (`all`); a pair that is not in it is never served.
public struct ControlGrant: Hashable, Sendable {
  public let peer: ControlPeer
  public let access: ControlAccess

  private init(_ peer: ControlPeer, _ access: ControlAccess) {
    self.peer = peer
    self.access = access
  }

  /// Every grant: each peer as its own access, and the command-line tool also as an MCP server,
  /// for `tinybouncer mcp`. Nothing is served above a peer's `ceiling`.
  public static let all: [ControlGrant] = [
    ControlGrant(.app, .app),
    ControlGrant(.cli, .command),
    ControlGrant(.cli, .mcpServer),
    ControlGrant(.mcp, .mcpServer),
  ]

  /// The grant for the peer signed with `signingIdentifier` asking for `access`, both as the peer
  /// sent them, or nil when the pair is not in `all`: an unknown identifier or access, or an
  /// access above what the peer may have.
  public init?(signingIdentifier: String, access: String) {
    guard let peer = ControlPeer(signingIdentifier: signingIdentifier),
      let access = ControlAccess(rawValue: access),
      let grant = Self.all.first(where: { $0.peer == peer && $0.access == access })
    else { return nil }
    self = grant
  }

  /// The role the service answers this grant's connections as.
  public var role: CallerRole { access.role }

  public var kind: CallerIdentity.Kind { access.kind }

  /// The short name rules and the audit log record for the caller.
  public var name: String {
    switch (peer, access) {
    case (.app, _): "Tiny Bouncer"
    case (.cli, .mcpServer): "tinybouncer mcp"
    case (.cli, _): "tinybouncer"
    case (.mcp, _): "tinybouncer-mcp"
    }
  }

  /// A name for the log and the endpoint: fixed text, never the peer's.
  public var label: String { "control.\(peer.shortName).\(access.rawValue)" }

  /// Who a connection served by this grant is, as the host decided it: the kind and name of the
  /// grant, the connection's `session`, the signature the endpoint's requirement checked, and
  /// the user and process id the connection's audit token gives.
  public func identity(session: UUID, teamID: String, user: CallerIdentity.User?, pid: Int)
    -> CallerIdentity
  {
    CallerIdentity(
      kind: kind, name: name, session: session, user: user,
      code: CallerIdentity.Code(
        codeID: "\(teamID)/\(peer.rawValue)", signingID: peer.rawValue, teamID: teamID),
      observed: CallerIdentity.Observed(pid: pid))
  }
}

extension ControlPeer {
  fileprivate var shortName: String {
    switch self {
    case .app: "app"
    case .cli: "tinybouncer"
    case .mcp: "tinybouncer-mcp"
    }
  }
}

/// How a peer reaches its endpoint in the system extension without the extension looking it up.
///
/// The extension has one Mach service, the one the system registers under `NEMachServiceName`,
/// and XPC checks one code-signing requirement per connection, against the connection's audit
/// token, on every message. So the Mach service is a door: its requirement admits the app and
/// both tools of the same team (`doorRequirement(teamID:)`), and it hands out the endpoint of an
/// anonymous listener for what the peer names: the recent flows for the app's identifier, or the
/// Control API for an identifier and an access (`ControlGrant`). Each listener requires exactly
/// its own identifier (`requirement(for:teamID:)`). Naming another identifier only gets a peer an
/// endpoint whose requirement it fails, so the name chooses a door and never a role; neither a pid
/// nor a lookup of the peer is ever used.
public enum PeerDoor {
  /// What a door leads to.
  public enum Endpoint: Hashable, Sendable {
    /// The recent flows, for the app.
    case flows
    /// The Control API, as a grant.
    case control(ControlGrant)
  }

  /// The recent-flows endpoint for the peer that names `signingIdentifier`, or nil for any name
  /// but the app's.
  public static func endpoint(forIdentifier signingIdentifier: String) -> Endpoint? {
    signingIdentifier == PeerRequirement.appIdentifier ? .flows : nil
  }

  /// The Control API endpoint for the peer that names `signingIdentifier` and asks for `access`,
  /// or nil when no grant has that pair.
  public static func controlEndpoint(forIdentifier signingIdentifier: String, access: String)
    -> Endpoint?
  {
    ControlGrant(signingIdentifier: signingIdentifier, access: access).map(Endpoint.control)
  }

  /// The requirement of the Mach service: signed through Apple's developer program by `teamID`,
  /// with the app's or either tool's identifier. Nil unless `teamID` is valid.
  public static func doorRequirement(teamID: String) -> String? {
    guard PeerRequirement.text(teamID: teamID) != nil else { return nil }
    let any = ControlPeer.allCases.map { "identifier \"\($0.rawValue)\"" }.joined(separator: " or ")
    return "anchor apple generic and (\(any)) and certificate leaf[subject.OU] = \"\(teamID)\""
  }

  /// The requirement of `endpoint`'s listener: the same team and exactly its peer's identifier.
  public static func requirement(for endpoint: Endpoint, teamID: String) -> String? {
    switch endpoint {
    case .flows: PeerRequirement.text(teamID: teamID)
    case .control(let grant): grant.peer.requirement(teamID: teamID)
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
