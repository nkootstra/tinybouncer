/// Which process a rule is about, or the helper process acting for it (`via`).
///
/// In JSON: `"any"`, `{"codeID": "EXAMPLE123/com.example.app"}` or `{"path": "/path/to/binary"}`.
public enum ProcessMatch: Hashable, Sendable {
  case any
  /// The code a process runs, by its code ID: `EXAMPLE123/com.example.app`,
  /// `apple/com.apple.Safari` or `cdhash/<40 lowercase hex digits>`.
  case codeID(CodeID)
  /// An executable path, for processes without a stable code-signing identity.
  case path(String)
}

extension ProcessMatch: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case codeID, path
  }

  public init(from decoder: any Decoder) throws {
    switch try WordOrTagged<CodingKeys>(from: decoder) {
    case .word("any"): self = .any
    case .word(let word): throw DecodingError.unknownWord(word, in: decoder)
    case .tagged(.codeID, let values):
      self = .codeID(try values.decode(CodeID.self, forKey: .codeID))
    case .tagged(.path, let values): self = .path(try values.decode(String.self, forKey: .path))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .any:
      var container = encoder.singleValueContainer()
      try container.encode("any")
    case .codeID(let codeID):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(codeID, forKey: .codeID)
    case .path(let path):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(path, forKey: .path)
    }
  }
}

/// Whose processes a rule covers: the logged-in user's (`me`), system processes, or `anyone`.
public enum OwnerMatch: String, Hashable, Sendable, Codable, CaseIterable {
  case me
  case system
  case anyone
}

/// The far end of a connection a rule covers.
///
/// In JSON: `"any"`, `"localNetwork"`, `{"host": "api.example.com"}`,
/// `{"domain": "example.com"}` or `{"ip": "192.0.2.0/24"}`.
public enum RemoteMatch: Hashable, Sendable {
  case any
  /// Addresses on the local network: private, link-local and loopback ranges.
  case localNetwork
  /// Exactly this hostname; a connection's hostname is compared ignoring case and a trailing dot.
  case host(DNSName)
  /// This domain and every subdomain of it, by whole labels: `example.com` covers
  /// `a.example.com` but not `notexample.com`.
  case domain(DNSName)
  /// Any address in this range; a single address is a full-length range.
  case ip(IPRange)
}

extension RemoteMatch: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case host, domain, ip
  }

  public init(from decoder: any Decoder) throws {
    switch try WordOrTagged<CodingKeys>(from: decoder) {
    case .word("any"): self = .any
    case .word("localNetwork"): self = .localNetwork
    case .word(let word): throw DecodingError.unknownWord(word, in: decoder)
    case .tagged(.host, let values):
      self = .host(
        try values.decodeName(
          forKey: .host,
          wildcardHint: "A host rule takes one name; use a domain rule to cover subdomains"))
    case .tagged(.domain, let values):
      self = .domain(
        try values.decodeName(
          forKey: .domain,
          wildcardHint: "A domain rule already covers every subdomain; leave out the \"*.\""))
    case .tagged(.ip, let values): self = .ip(try values.decode(IPRange.self, forKey: .ip))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .any, .localNetwork:
      var container = encoder.singleValueContainer()
      try container.encode(self == .any ? "any" : "localNetwork")
    case .host(let host):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(host.text, forKey: .host)
    case .domain(let domain):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(domain.text, forKey: .domain)
    case .ip(let range):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(range, forKey: .ip)
    }
  }
}

extension KeyedDecodingContainer {
  /// A name no connection can have would make the rule silently match nothing, and a deny rule
  /// that matches nothing lets the traffic through.
  fileprivate func decodeName(forKey key: Key, wildcardHint: String) throws -> DNSName {
    let name = try decode(String.self, forKey: key)
    if let flaw = Hostname.flaw(in: name, wildcardHint: wildcardHint) {
      throw DecodingError.dataCorruptedError(
        forKey: key, in: self, debugDescription: "\(flaw): \(name)")
    }
    return DNSName(name)
  }
}

/// The name in a host or domain rule, kept in the form matching compares: ASCII letters lowercased
/// and a trailing dot dropped, so two names that cover the same connections are equal values and
/// encode the same way.
///
/// Making one does not check the name; decoding a `RemoteMatch` refuses names no connection can
/// have.
public struct DNSName: Hashable, Sendable, ExpressibleByStringLiteral {
  /// The canonical form, such as `example.com`.
  public let text: String

  public init(_ name: String) {
    text = String(decoding: Hostname.trimmed(name).map(Hostname.lowercased), as: UTF8.self)
  }

  public init(stringLiteral name: String) {
    self.init(name)
  }

  /// A name already in canonical form, such as one a compiled blocklist stored.
  init(canonical text: String) {
    self.text = text
  }
}

/// One port or an inclusive range of ports; `"443"` or `"8000-8100"` in JSON.
public struct PortRange: Hashable, Sendable {
  public let lowerBound: UInt16
  public let upperBound: UInt16

  public init(_ port: UInt16) {
    lowerBound = port
    upperBound = port
  }

  /// Fails when `lowerBound` is above `upperBound`.
  public init?(_ lowerBound: UInt16, through upperBound: UInt16) {
    guard lowerBound <= upperBound else { return nil }
    self.init(checked: lowerBound, upperBound)
  }

  fileprivate init(checked lowerBound: UInt16, _ upperBound: UInt16) {
    self.lowerBound = lowerBound
    self.upperBound = upperBound
  }

  init?(_ text: Substring) {
    let bounds = text.split(separator: "-", omittingEmptySubsequences: false)
    guard (1...2).contains(bounds.count),
      let lower = Self.port(bounds[0]), let upper = Self.port(bounds[bounds.count - 1])
    else { return nil }
    self.init(lower, through: upper)
  }

  private static func port(_ text: Substring) -> UInt16? {
    // UInt16(_:) alone would accept a sign, so check the digits first.
    guard text.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) })
    else { return nil }
    return UInt16(text)
  }
}

extension PortRange: CustomStringConvertible {
  public var description: String {
    lowerBound == upperBound ? "\(lowerBound)" : "\(lowerBound)-\(upperBound)"
  }
}

extension PortRange: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    let text = try container.decode(String.self)
    guard let range = PortRange(Substring(text)) else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "Not a port or port range: \(text)")
    }
    self = range
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(description)
  }
}

/// The remote ports a rule covers: any port, or a set of ports and port ranges.
///
/// In JSON: `"any"` or `["443", "8000-8100"]`. A set is kept sorted with overlapping
/// and adjacent ranges merged, so each set has one spelling.
public struct PortMatch: Hashable, Sendable {
  /// The merged ranges, or nil for any port.
  public let ranges: [PortRange]?

  public static let any = PortMatch(ranges: nil)

  /// Only these ports. An empty list matches no port at all.
  public static func only(_ ranges: [PortRange]) -> PortMatch {
    var merged: [PortRange] = []
    for range in ranges.sorted(by: { $0.lowerBound < $1.lowerBound }) {
      if let last = merged.last, Int(range.lowerBound) <= Int(last.upperBound) + 1 {
        merged[merged.count - 1] = PortRange(
          checked: last.lowerBound, max(last.upperBound, range.upperBound))
      } else {
        merged.append(range)
      }
    }
    return PortMatch(ranges: merged)
  }

  private init(ranges: [PortRange]?) {
    self.ranges = ranges
  }
}

extension PortMatch: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    if let word = try? container.decode(String.self) {
      guard word == "any" else { throw DecodingError.unknownWord(word, in: decoder) }
      self = .any
      return
    }
    let ranges = try container.decode([PortRange].self)
    guard !ranges.isEmpty else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "A port list needs at least one port")
    }
    self = .only(ranges)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    if let ranges {
      try container.encode(ranges)
    } else {
      try container.encode("any")
    }
  }
}

/// The IP protocol a rule covers.
public enum ProtocolMatch: String, Hashable, Sendable, Codable, CaseIterable {
  case any
  case tcp
  case udp
  case icmp
}

/// Which way a rule applies: connections this Mac opens (`outgoing`), accepts (`incoming`), or `both`.
public enum DirectionMatch: String, Hashable, Sendable, Codable, CaseIterable {
  case outgoing
  case incoming
  case both
}
