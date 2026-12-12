import Identity
import TinyBouncerCore

/// What the system tells the filter about a new flow, as plain values, and the connection the
/// rules are asked about.
///
/// Only what the system gives is used: the hostname the flow was opened by and the endpoints. No
/// packet is read, so a flow opened by address alone is matched by its address only.
public struct FlowFacts: Hashable, Sendable {
  public var direction: FlowDirection
  /// The socket's protocol number: 6 for TCP, 17 for UDP, 1 and 58 for ICMP.
  public var socketProtocol: Int32
  public var remoteHostname: String?
  /// The remote host as the system printed it: an address, possibly with a zone (`fe80::1%en0`).
  public var remoteHost: String?
  public var remotePort: UInt16?
  public var localPort: UInt16?
  /// The effective user of the process the flow belongs to, from its audit token.
  public var effectiveUserID: UInt32?

  public init(
    direction: FlowDirection, socketProtocol: Int32, remoteHostname: String? = nil,
    remoteHost: String? = nil, remotePort: UInt16? = nil, localPort: UInt16? = nil,
    effectiveUserID: UInt32? = nil
  ) {
    self.direction = direction
    self.socketProtocol = socketProtocol
    self.remoteHostname = remoteHostname
    self.remoteHost = remoteHost
    self.remotePort = remotePort
    self.localPort = localPort
    self.effectiveUserID = effectiveUserID
  }

  /// The user ids below this are the system's own accounts; people's accounts start at 501.
  public static let firstPersonUserID: UInt32 = 500

  /// The connection to ask the rules about, opened by `process`; nil when the rules cannot
  /// describe it: no direction, or a protocol other than TCP, UDP and ICMP.
  ///
  /// The service port is the remote one going out and the local one coming in. The owner is
  /// `system` for the system's accounts, root included, and `me` for anyone else: with no console
  /// user to compare with, every person on the Mac counts as `me`. Without a user id it is
  /// `otherUser`, which only rules for `anyone` match.
  ///
  /// `risky` says the program is one nobody vouches for (`ProgramRisk`); only `alertOnRisk`
  /// reads it.
  public func connection(by process: ProcessIdentity, risky: Bool = false) -> ConnectionAttempt? {
    let direction: Direction
    switch self.direction {
    case .outbound: direction = .outgoing
    case .inbound: direction = .incoming
    case .unknown: return nil
    }
    let networkProtocol: NetworkProtocol
    switch socketProtocol {
    case 6: networkProtocol = .tcp
    case 17: networkProtocol = .udp
    case 1, 58: networkProtocol = .icmp
    default: return nil
    }
    let owner: ProcessOwner =
      effectiveUserID.map { $0 < Self.firstPersonUserID || $0 > Int32.max ? .system : .me }
      ?? .otherUser
    let port = networkProtocol == .icmp ? nil : (direction == .outgoing ? remotePort : localPort)
    let hostname = remoteHostname.flatMap { $0.isEmpty ? nil : $0 }
    return ConnectionAttempt(
      process: process, owner: owner, remoteHostname: hostname,
      remoteAddress: remoteHost.flatMap(Self.address), port: port, protocol: networkProtocol,
      direction: direction, isRisky: risky)
  }

  /// The address in `text`, without the zone an IPv6 link-local address may carry; nil for a name.
  static func address(_ text: String) -> InternetAddress? {
    InternetAddress(text.split(separator: "%", maxSplits: 1).first ?? "")
  }
}

extension ProcessIdentity {
  /// A program whose code could not be identified: no code ID and no path, so the rules that name
  /// a process pass it by.
  public static let unidentified = ProcessIdentity(codeID: nil, path: nil)

  /// The process a finished lookup names for the rules, or nil when the lookup failed for a reason
  /// that may pass, and the flow is allowed without asking them.
  ///
  /// - Found code: its code ID, and its executable path (`executablePath` when the lookup gave
  ///   none).
  /// - Unsigned code: no code ID, and `executablePath`, so a path rule can name it; read it only
  ///   for this answer (`needsExecutablePath`).
  /// - Any other lasting issue, such as a signature that does not hold: `unidentified`, matched
  ///   by the rules for any program only; a path would let a tampered program pass for the one
  ///   at that path.
  /// - The process gone, its executable unreadable, no token or an error from the system: nil.
  ///   Such a lookup may succeed the next time, and deciding without it could drop a program that a
  ///   rule allows by name.
  public init?(_ resolution: Resolution, executablePath: String?) {
    switch resolution {
    case .resolved(let identity, _):
      self.init(codeID: identity.codeID, path: identity.executablePath ?? executablePath)
    case .failed(.unsigned):
      self.init(codeID: nil, path: executablePath)
    case .gone, .failed(.processGone), .failed(.executableUnreadable), .failed(.tokenMissing),
      .failed(.lookupFailed):
      return nil
    case .failed:
      self = .unidentified
    }
  }

  /// Whether `init(_:executablePath:)` uses the path for `resolution`.
  public static func needsExecutablePath(_ resolution: Resolution) -> Bool {
    resolution == .failed(.unsigned)
  }
}
