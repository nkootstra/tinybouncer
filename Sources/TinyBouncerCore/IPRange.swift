/// A CIDR block such as `10.0.0.0/8` or `2001:db8::/32`; a single address is a full-length block.
///
/// Host bits are cleared on creation, so `192.168.1.77/24` is the same range as `192.168.1.0/24`.
public struct IPRange: Hashable, Sendable {
  /// The first address of the range.
  public let network: InternetAddress
  /// How many leading bits every address in the range shares: 0...32 for IPv4, 0...128 for IPv6.
  public let prefixLength: Int

  public init?(network: InternetAddress, prefixLength: Int) {
    guard (0...network.bitWidth).contains(prefixLength) else { return nil }
    self.network = network.masked(toPrefix: prefixLength)
    self.prefixLength = prefixLength
  }

  /// Parses `address/prefix`, or a bare address as a range of one.
  public init?(_ text: some StringProtocol) {
    let parts = text.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count <= 2, let address = InternetAddress(parts[0]) else { return nil }
    guard parts.count == 2 else {
      self.init(network: address, prefixLength: address.bitWidth)
      return
    }
    // Int(_:) alone would accept a sign, so check the digits first.
    guard (1...3).contains(parts[1].utf8.count),
      parts[1].utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }),
      let prefixLength = Int(parts[1])
    else { return nil }
    self.init(network: address, prefixLength: prefixLength)
  }

  /// Whether `address` is in this range; an IPv4 range never contains an IPv6 address or vice versa.
  public func contains(_ address: InternetAddress) -> Bool {
    address.bitWidth == network.bitWidth && address.masked(toPrefix: prefixLength) == network
  }
}

extension IPRange: CustomStringConvertible {
  public var description: String {
    prefixLength == network.bitWidth ? network.description : "\(network)/\(prefixLength)"
  }
}

extension IPRange: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    let text = try container.decode(String.self)
    guard let range = IPRange(text) else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "Not an IP range: \(text)")
    }
    self = range
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(description)
  }
}
