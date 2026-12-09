extension RuleDefinition {
  /// Whether every criterion of this definition covers `connection`.
  ///
  /// A rule's `enabled` is not part of it; `PolicySnapshot` leaves disabled rules out.
  public func matches(_ connection: ConnectionAttempt) -> Bool {
    direction.matches(connection.direction)
      && `protocol`.matches(connection.protocol)
      && ports.matches(connection.port)
      && owner.matches(connection.owner)
      && process.matches(connection.process)
      && viaMatches(connection.via)
      && remote.matches(hostname: connection.remoteHostname, address: connection.remoteAddress)
  }

  private func viaMatches(_ helper: ProcessIdentity?) -> Bool {
    guard let via else { return true }
    guard let helper else { return false }
    return via.matches(helper)
  }
}

extension ProcessMatch {
  func matches(_ identity: ProcessIdentity) -> Bool {
    switch self {
    case .any: true
    case .codeID(let codeID): identity.codeID == codeID
    case .path(let path): identity.path == path
    }
  }
}

extension OwnerMatch {
  func matches(_ owner: ProcessOwner) -> Bool {
    switch self {
    case .me: owner == .me
    case .system: owner == .system
    case .anyone: true
    }
  }
}

extension ProtocolMatch {
  func matches(_ networkProtocol: NetworkProtocol) -> Bool {
    switch self {
    case .any: true
    case .tcp: networkProtocol == .tcp
    case .udp: networkProtocol == .udp
    case .icmp: networkProtocol == .icmp
    }
  }
}

extension DirectionMatch {
  func matches(_ direction: Direction) -> Bool {
    switch self {
    case .outgoing: direction == .outgoing
    case .incoming: direction == .incoming
    case .both: true
    }
  }
}

extension PortMatch {
  func matches(_ port: UInt16?) -> Bool {
    guard let ranges else { return true }
    guard let port else { return false }
    return ranges.contains { $0.lowerBound <= port && port <= $0.upperBound }
  }
}

extension RemoteMatch {
  /// The ranges `localNetwork` covers: RFC 1918 private ranges, IPv4 and IPv6 loopback and
  /// link-local, IPv6 unique local addresses, link-local multicast and IPv4 broadcast.
  ///
  /// Carrier-grade NAT (100.64.0.0/10) is left out: it is the provider's network, not the user's.
  public static let localNetworkRanges: [IPRange] = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "224.0.0.0/24", "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10", "ff02::/16",
  ].map { IPRange($0)! }

  /// Whether a connection to `hostname` at `address` is covered; either may be unknown (nil), and
  /// a criterion that needs the unknown one does not match.
  public func matches(hostname: String?, address: InternetAddress?) -> Bool {
    switch self {
    case .any:
      return true
    case .localNetwork:
      guard let address else { return false }
      return Self.localNetworkRanges.contains { $0.contains(anyFormOf: address) }
    case .host(let host):
      guard let hostname else { return false }
      return Hostname.equal(hostname, host.text)
    case .domain(let domain):
      guard let hostname else { return false }
      return Hostname.isWithin(hostname, domain: domain.text)
    case .ip(let range):
      guard let address else { return false }
      return range.contains(anyFormOf: address)
    }
  }
}

extension IPRange {
  /// Dual-stack sockets report IPv4 peers as IPv4-mapped IPv6 (`::ffff:192.0.2.1`), so an
  /// IPv4 rule has to see through that form or it would be silently bypassed.
  func contains(anyFormOf address: InternetAddress) -> Bool {
    if contains(address) { return true }
    guard let ipv4 = address.mappedIPv4 else { return false }
    return contains(ipv4)
  }
}

/// Hostname comparison on UTF-8 bytes, so the per-connection path allocates nothing.
/// DNS names are ASCII on the wire (IDNs arrive as punycode), so ASCII case folding suffices.
enum Hostname {
  private static let dot = UInt8(ascii: ".")

  static func equal(_ lhs: String, _ rhs: String) -> Bool {
    let lhs = trimmed(lhs)
    return !lhs.isEmpty && equalIgnoringCase(lhs, trimmed(rhs))
  }

  /// Whether `hostname` is `domain` or a subdomain of it, by whole labels.
  static func isWithin(_ hostname: String, domain: String) -> Bool {
    let name = trimmed(hostname)
    let domain = trimmed(domain)
    guard !domain.isEmpty, name.count >= domain.count else { return false }
    let suffix = name.suffix(domain.count)
    guard equalIgnoringCase(suffix, domain) else { return false }
    return suffix.startIndex == name.startIndex
      || name[name.index(before: suffix.startIndex)] == dot
  }

  /// Labels in a name: `api.example.com` has three.
  static func labelCount(_ name: String) -> Int {
    let name = trimmed(name)
    return name.isEmpty ? 0 : name.reduce(1) { $1 == dot ? $0 + 1 : $0 }
  }

  /// Why no hostname can be `name` or lie within it, or nil when one can. Allows ASCII letters,
  /// digits, `-` and `_` (real names such as `_dmarc.example.com` use it) and one trailing dot.
  static func flaw(in name: String, wildcardHint: String) -> String? {
    let name = trimmed(name)
    if name.contains(UInt8(ascii: "*")) { return wildcardHint }
    guard !name.isEmpty else { return "Empty name" }
    guard name.count <= 253 else { return "Name longer than 253 bytes" }
    for label in name.split(separator: dot, omittingEmptySubsequences: false) {
      guard !label.isEmpty else { return "Empty label" }
      guard label.count <= 63 else { return "Label longer than 63 bytes" }
      guard label.allSatisfy(isNameByte) else {
        return "Only ASCII letters, digits, '-' and '_' are allowed; write other names in punycode"
      }
    }
    return nil
  }

  private static func isNameByte(_ byte: UInt8) -> Bool {
    switch byte {
    case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
      UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
      true
    default: false
    }
  }

  static func trimmed(_ name: String) -> Substring.UTF8View {
    let bytes = name.utf8[...]
    return bytes.last == dot ? bytes.dropLast() : bytes
  }

  private static func equalIgnoringCase(_ lhs: Substring.UTF8View, _ rhs: Substring.UTF8View)
    -> Bool
  {
    lhs.elementsEqual(rhs) { lowercased($0) == lowercased($1) }
  }

  static func lowercased(_ byte: UInt8) -> UInt8 {
    (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) ? byte | 0x20 : byte
  }
}
