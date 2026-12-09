import Foundation
import TinyBouncerCore

/// Who called the Control API, as the host that received the request saw it: never what the
/// request says. Its keys say how far each part can be trusted.
///
/// - Verified by the host: `kind`, `name` and `session`, always there, and `user` and `code`,
///   there only when the host validated them for the connecting process.
/// - Observed by the host, best effort, under `observed`: what the host saw of the process but
///   cannot prove, such as its path or the programs that started it. A process can hide or fake
///   each of these, so never treat them as evidence.
/// - Claimed by the client: not here at all, but in an audit entry's `claimedClient`.
///
/// The system extension will fill `user`, `code` and `observed` from the connecting process; until
/// it exists only the fake fills them, with fictional values. Process arguments are never
/// recorded.
///
/// Read tolerantly, like every answer: keys this version does not know are ignored, and a newer
/// `kind` is kept as unknown. Every string in it names something the caller may have chosen, such
/// as a path or a user name: escape it before showing it. Its `description` leaves them out, so
/// interpolating one never puts them on a terminal unescaped.
public struct CallerIdentity: Hashable, Sendable {
  /// The `name` of the service itself, on what it does on its own, such as expiring a proposal.
  public static let serviceName = "service"

  /// Verified: which kind of client called, or the service itself.
  public var kind: Open<Kind>
  /// Verified: a short name, the one rules and proposals record as `createdBy`, `requestedBy`
  /// and `resolvedBy`.
  public var name: String
  /// Verified: assigned by the host to each connection, so everything one connection did groups
  /// together.
  public var session: UUID
  /// Verified: the user the calling process runs as.
  public var user: User?
  /// Verified: the code signature of the calling process, as the host validated it.
  public var code: Code?
  /// Observed, best effort: what the host saw of the calling process and cannot prove.
  public var observed: Observed?

  public init(
    kind: Kind, name: String, session: UUID, user: User? = nil, code: Code? = nil,
    observed: Observed? = nil
  ) {
    self.kind = .known(kind)
    self.name = name
    self.session = session
    self.user = user
    self.code = code
    self.observed = observed
  }

  /// The service itself, acting on its own in `session`.
  public static func service(session: UUID) -> CallerIdentity {
    CallerIdentity(kind: .service, name: serviceName, session: session)
  }

  /// What kind of caller it is. A newer service may add values; a client keeps one it does not
  /// know as unknown.
  public enum Kind: String, Hashable, Sendable, Codable, CaseIterable {
    /// The `tinybouncer` command-line tool.
    case cli
    /// The `tinybouncer-mcp` server.
    case mcp
    /// The menu-bar app.
    case app
    /// The service itself.
    case service
  }

  /// A user account: its numeric id and short name. Verified.
  public struct User: Hashable, Sendable {
    public var id: Int
    public var name: String

    public init(id: Int, name: String) {
      self.id = id
      self.name = name
    }
  }

  /// The code signature of the calling process, as the host validated it: its code-signing
  /// identity (`EXAMPLE123/com.example.app`), signing identifier, team and code directory hash, each
  /// there when the signature has one. Verified.
  public struct Code: Hashable, Sendable {
    public var codeID: String?
    public var signingID: String?
    public var teamID: String?
    public var cdhash: String?

    public init(
      codeID: String? = nil, signingID: String? = nil, teamID: String? = nil, cdhash: String? = nil
    ) {
      self.codeID = codeID
      self.signingID = signingID
      self.teamID = teamID
      self.cdhash = cdhash
    }
  }

  /// What the host saw of the calling process, best effort, and cannot prove: its executable's
  /// path, its process id, the programs that started it, nearest first, and whether it has a
  /// controlling terminal. A process id can be reused, a parent can exit or be hidden by a double
  /// fork, and a path can change after the check, so none of it is evidence.
  ///
  /// `terminal` says only that the process has a controlling terminal; it does not prove that a
  /// person is there, since any program can run another under a pseudo-terminal.
  public struct Observed: Hashable, Sendable {
    public var path: String?
    public var pid: Int?
    /// The programs that started the caller, nearest first: what started an MCP server, or the
    /// shell and the app above a command.
    public var launchedBy: [Executable]?
    public var terminal: Bool?

    public init(
      path: String? = nil, pid: Int? = nil, launchedBy: [Executable]? = nil, terminal: Bool? = nil
    ) {
      self.path = path
      self.pid = pid
      self.launchedBy = launchedBy
      self.terminal = terminal
    }
  }

  /// A program the host saw start the caller, best effort: its code-signing identity when it is
  /// signed, and its executable's path.
  ///
  /// Not `ProcessIdentity`, which matches connections: there the path may be missing and `null`
  /// reads as absent, while an answer here always has a path and refuses `null`.
  public struct Executable: Hashable, Sendable {
    public var codeID: String?
    public var path: String

    public init(codeID: String? = nil, path: String) {
      self.codeID = codeID
      self.path = path
    }
  }
}

extension CallerIdentity.Kind: ExtensibleValue {}

/// What a client says about itself, such as the name and version an agent harness gives when it
/// connects to the MCP server. Claimed, so untrusted: nothing checks it, and any caller can claim
/// any name, a role's name or `tinybouncer` included. The service records it beside the identity
/// and never decides anything by it.
///
/// In a request it is strict: an unknown key, a `null` or a value longer than `maximumLength`
/// Unicode scalars makes the envelope `invalidRequest`. In an audit entry it is read tolerantly,
/// like every answer. Its `description` leaves out both strings.
public struct ClaimedClient: Hashable, Sendable {
  /// The most Unicode scalars `name` and `version` may each hold in a request.
  public static let maximumLength = 100

  public var name: String
  public var version: String

  public init(name: String, version: String) {
    self.name = name
    self.version = version
  }

  /// `name` and `version` cut to `maximumLength` Unicode scalars each, for a client that passes
  /// on what another program told it.
  public init(truncatingName name: String, version: String) {
    func cut(_ text: String) -> String {
      var scalars = String.UnicodeScalarView()
      scalars.append(contentsOf: text.unicodeScalars.prefix(Self.maximumLength))
      return String(scalars)
    }
    self.init(name: cut(name), version: cut(version))
  }
}

// Codable. Every type here is read as an answer: unknown keys are ignored, and `null` is refused
// where a key may be left out, as the schema does.

extension CallerIdentity: Codable {
  private enum CodingKeys: String, CodingKey {
    case kind, name, session, user, code, observed
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    kind = try container.decode(Open<Kind>.self, forKey: .kind)
    name = try container.decode(String.self, forKey: .name)
    session = try container.decode(UUID.self, forKey: .session)
    user = try container.decodeUnlessAbsent(User.self, forKey: .user)
    code = try container.decodeUnlessAbsent(Code.self, forKey: .code)
    observed = try container.decodeUnlessAbsent(Observed.self, forKey: .observed)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(kind, forKey: .kind)
    try container.encode(name, forKey: .name)
    try container.encode(session, forKey: .session)
    try container.encodeIfPresent(user, forKey: .user)
    try container.encodeIfPresent(code, forKey: .code)
    try container.encodeIfPresent(observed, forKey: .observed)
  }
}

extension CallerIdentity.User: Codable {}

extension CallerIdentity.Code: Codable {
  private enum CodingKeys: String, CodingKey {
    case codeID, signingID, teamID, cdhash
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    codeID = try container.decodeUnlessAbsent(String.self, forKey: .codeID)
    signingID = try container.decodeUnlessAbsent(String.self, forKey: .signingID)
    teamID = try container.decodeUnlessAbsent(String.self, forKey: .teamID)
    cdhash = try container.decodeUnlessAbsent(String.self, forKey: .cdhash)
  }
}

extension CallerIdentity.Observed: Codable {
  private enum CodingKeys: String, CodingKey {
    case path, pid, launchedBy, terminal
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    path = try container.decodeUnlessAbsent(String.self, forKey: .path)
    pid = try container.decodeUnlessAbsent(Int.self, forKey: .pid)
    launchedBy = try container.decodeUnlessAbsent(
      [CallerIdentity.Executable].self, forKey: .launchedBy)
    terminal = try container.decodeUnlessAbsent(Bool.self, forKey: .terminal)
  }
}

extension CallerIdentity.Executable: Codable {
  private enum CodingKeys: String, CodingKey {
    case codeID, path
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    codeID = try container.decodeUnlessAbsent(String.self, forKey: .codeID)
    path = try container.decode(String.self, forKey: .path)
  }
}

/// Tolerant, as in an answer. A request envelope reads its `client` with `init(strictlyFrom:)`.
extension ClaimedClient: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case name, version
  }

  /// Refuses keys other than `name` and `version`, and either one over `maximumLength` Unicode
  /// scalars with `ControlError.invalidRequest`.
  init(strictlyFrom decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    try self.init(from: decoder)
    for (field, text) in [("name", name), ("version", version)]
    where text.unicodeScalars.count > Self.maximumLength {
      throw ControlError.invalidRequest(
        reason: "client.\(field) may hold at most \(Self.maximumLength) characters")
    }
  }
}

// Descriptions that leave out every string a caller could have chosen.

extension CallerIdentity: CustomStringConvertible {
  public var description: String {
    var parts = ["kind: \(kind.withheldDescription)", "session: \(session.uuidString)"]
    if let user { parts.append("user: \(user)") }
    if let code { parts.append("code: \(code)") }
    if let observed { parts.append("observed: \(observed)") }
    return "CallerIdentity(\(parts.joined(separator: ", ")), strings withheld)"
  }
}

extension CallerIdentity.User: CustomStringConvertible {
  public var description: String { "User(id: \(id), name withheld)" }
}

extension CallerIdentity.Code: CustomStringConvertible {
  public var description: String { "Code(identifiers withheld)" }
}

extension CallerIdentity.Observed: CustomStringConvertible {
  public var description: String {
    var parts: [String] = []
    if let pid { parts.append("pid: \(pid)") }
    if let launchedBy { parts.append("launchedBy: \(launchedBy.count) programs") }
    if let terminal { parts.append("terminal: \(terminal)") }
    parts.append("paths withheld")
    return "Observed(\(parts.joined(separator: ", ")))"
  }
}

extension CallerIdentity.Executable: CustomStringConvertible {
  public var description: String { "Executable(path and code ID withheld)" }
}

extension ClaimedClient: CustomStringConvertible {
  public var description: String { "ClaimedClient(name and version withheld)" }
}

extension Open {
  /// The known value, or `unknown` without what the service sent, which could be any text.
  var withheldDescription: String {
    switch self {
    case .known(let value): "\(value)"
    case .unknown: "unknown"
    }
  }
}
