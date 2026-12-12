/// A connection to decide: one the system is about to make or accept, or a hypothetical one
/// ("what would happen if this app connected there?").
public struct ConnectionAttempt: Hashable, Sendable, Codable {
  /// The app responsible for the connection.
  public var process: ProcessIdentity
  /// The helper process that opened the connection on the app's behalf, if any.
  public var via: ProcessIdentity?
  public var owner: ProcessOwner
  /// The hostname the app asked for, when known.
  public var remoteHostname: String?
  /// The address of the far end, when known.
  public var remoteAddress: InternetAddress?
  /// The service port: the remote port of an outgoing connection, the local port of an incoming
  /// one. Nil for protocols without ports, such as ICMP.
  public var port: UInt16?
  public var `protocol`: NetworkProtocol
  public var direction: Direction
  /// Whether the program behind the connection is one nobody vouches for: unsigned, ad-hoc,
  /// signed without an Apple, Developer ID or App Store anchor, or its signature does not hold.
  /// Only `alertOnRisk` reads it. The extension sets it from the code identity lookup; a rule
  /// never matches on it, and it is not part of what is encoded.
  public var isRisky: Bool = false

  private enum CodingKeys: String, CodingKey, CaseIterable {
    case process, via, owner, remoteHostname, remoteAddress, port, `protocol`, direction
  }

  public init(
    process: ProcessIdentity,
    via: ProcessIdentity? = nil,
    owner: ProcessOwner,
    remoteHostname: String? = nil,
    remoteAddress: InternetAddress? = nil,
    port: UInt16?,
    protocol: NetworkProtocol,
    direction: Direction,
    isRisky: Bool = false
  ) {
    self.process = process
    self.via = via
    self.owner = owner
    self.remoteHostname = remoteHostname
    self.remoteAddress = remoteAddress
    self.port = port
    self.protocol = `protocol`
    self.direction = direction
    self.isRisky = isRisky
  }
}

/// Who a process is: its code ID (`EXAMPLE123/com.example.app`) and/or executable path.
public struct ProcessIdentity: Hashable, Sendable, Codable {
  /// What Identity's `CodeIdentity.codeID` gives for the process's code; nil when nothing stable
  /// names it.
  public var codeID: CodeID?
  public var path: String?

  public init(codeID: CodeID?, path: String?) {
    self.codeID = codeID
    self.path = path
  }
}

/// Whose process it is: the logged-in user's (`me`), the system's, or another user's.
public enum ProcessOwner: String, Hashable, Sendable, Codable, CaseIterable {
  case me
  case system
  case otherUser
}

/// The IP protocol of a connection.
public enum NetworkProtocol: String, Hashable, Sendable, Codable, CaseIterable {
  case tcp
  case udp
  case icmp
}

/// Whether this Mac opens the connection (`outgoing`) or accepts it (`incoming`).
public enum Direction: String, Hashable, Sendable, Codable, CaseIterable {
  case outgoing
  case incoming
}
