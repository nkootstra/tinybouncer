/// An IPv4 or IPv6 address of a remote endpoint, parsed and printed without any OS networking API.
///
/// Printed in canonical form: dotted decimal for IPv4, RFC 5952 for IPv6.
public enum InternetAddress: Hashable, Sendable {
  case v4(UInt32)
  case v6(UInt128)

  /// Parses dotted decimal IPv4 or textual IPv6 (including a trailing dotted IPv4 part).
  ///
  /// Rejects zone IDs, leading zeros in IPv4 octets and any surrounding whitespace.
  public init?(_ text: some StringProtocol) {
    let text = Substring(text)
    if text.contains(":") {
      guard let value = Self.parseIPv6(text) else { return nil }
      self = .v6(value)
    } else {
      guard let value = Self.parseIPv4(text) else { return nil }
      self = .v4(value)
    }
  }

  var bitWidth: Int {
    switch self {
    case .v4: 32
    case .v6: 128
    }
  }

  /// The IPv4 address inside an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`).
  var mappedIPv4: InternetAddress? {
    guard case .v6(let value) = self, value >> 32 == 0xFFFF else { return nil }
    return .v4(UInt32(truncatingIfNeeded: value))
  }

  /// Keeps the first `prefixLength` bits and clears the rest.
  func masked(toPrefix prefixLength: Int) -> InternetAddress {
    // Smart shifts yield zero when shifting by the full width, so /0 needs no special case.
    switch self {
    case .v4(let value): .v4(value & ~(UInt32.max >> prefixLength))
    case .v6(let value): .v6(value & ~(UInt128.max >> prefixLength))
    }
  }

  private static func parseIPv4(_ text: Substring) -> UInt32? {
    var value: UInt32 = 0
    var octet: UInt32 = 0
    var digits = 0
    var dots = 0
    for byte in text.utf8 {
      switch byte {
      case UInt8(ascii: "0")...UInt8(ascii: "9"):
        // A leading zero reads as octal to some parsers, so refuse the ambiguity.
        if digits > 0 && octet == 0 { return nil }
        octet = octet * 10 + UInt32(byte - UInt8(ascii: "0"))
        digits += 1
        if octet > 255 { return nil }
      case UInt8(ascii: "."):
        guard digits > 0, dots < 3 else { return nil }
        value = value << 8 | octet
        octet = 0
        digits = 0
        dots += 1
      default:
        return nil
      }
    }
    guard digits > 0, dots == 3 else { return nil }
    return value << 8 | octet
  }

  private static func parseIPv6(_ text: Substring) -> UInt128? {
    let halves = text.split(separator: "::", omittingEmptySubsequences: false)
    guard halves.count <= 2,
      let head = parseGroups(halves[0], allowsIPv4Tail: halves.count == 1),
      let tail = halves.count == 2 ? parseGroups(halves[1], allowsIPv4Tail: true) : []
    else { return nil }
    // "::" stands for at least one zero group.
    guard halves.count == 2 ? head.count + tail.count <= 7 : head.count == 8 else { return nil }
    var value: UInt128 = 0
    for (index, group) in head.enumerated() {
      value |= UInt128(group) << (112 - 16 * index)
    }
    for (index, group) in tail.reversed().enumerated() {
      value |= UInt128(group) << (16 * index)
    }
    return value
  }

  private static func parseGroups(_ part: Substring, allowsIPv4Tail: Bool) -> [UInt16]? {
    guard !part.isEmpty else { return [] }
    let fields = part.split(separator: ":", omittingEmptySubsequences: false)
    var groups: [UInt16] = []
    for (index, field) in fields.enumerated() {
      if allowsIPv4Tail && index == fields.count - 1 && field.contains(".") {
        guard let ipv4 = parseIPv4(field) else { return nil }
        groups.append(UInt16(truncatingIfNeeded: ipv4 >> 16))
        groups.append(UInt16(truncatingIfNeeded: ipv4))
        continue
      }
      // UInt16(_:radix:) alone would accept a sign, so check the digits first.
      guard (1...4).contains(field.utf8.count), field.allSatisfy(\.isHexDigit),
        let group = UInt16(field, radix: 16)
      else { return nil }
      groups.append(group)
    }
    return groups
  }
}

extension InternetAddress: CustomStringConvertible {
  public var description: String {
    switch self {
    case .v4(let value):
      return (0..<4).map { String(value >> (24 - 8 * $0) & 0xFF) }.joined(separator: ".")
    case .v6(let value):
      if let ipv4 = mappedIPv4 {
        return "::ffff:\(ipv4)"
      }
      let groups = (0..<8).map { UInt16(truncatingIfNeeded: value >> (112 - 16 * $0)) }
      let (start, length) = longestZeroRun(groups)
      let hex = groups.map { String($0, radix: 16) }
      guard length >= 2 else { return hex.joined(separator: ":") }
      let head = hex[..<start].joined(separator: ":")
      let tail = hex[(start + length)...].joined(separator: ":")
      return head + "::" + tail
    }
  }

  /// The first longest run of zero groups, which RFC 5952 compresses to "::".
  private func longestZeroRun(_ groups: [UInt16]) -> (start: Int, length: Int) {
    var best = (start: 0, length: 0)
    var runStart = 0
    for (index, group) in groups.enumerated() {
      if group != 0 {
        runStart = index + 1
      } else if index - runStart + 1 > best.length {
        best = (runStart, index - runStart + 1)
      }
    }
    return best
  }
}

extension InternetAddress: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    let text = try container.decode(String.self)
    guard let address = InternetAddress(text) else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "Not an IP address: \(text)")
    }
    self = address
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(description)
  }
}
