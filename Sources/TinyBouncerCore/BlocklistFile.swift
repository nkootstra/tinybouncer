/// The entries of a blocklist read from text: a hosts file, a list of domains one per line, a list
/// of addresses and CIDR ranges, or any mix of these lines. Pure; reading the bytes is the
/// caller's job.
///
/// Blocklists come from the internet, so every byte is treated as hostile. Unlike a rules file, a
/// blocklist may skip a line it cannot read: each such line is reported in `refusedLines` with its
/// number and why, and the rest is kept. Missing one blocked name blocks a little less; refusing
/// a whole list over one bad line would block nothing. A line is refused whole, never repaired or
/// shortened, so a malformed line can never become a wider entry. Input over the byte or entry
/// cap is refused as a whole, since keeping a prefix of it would silently drop entries.
///
/// Lines end in LF or CRLF; a UTF-8 byte order mark at the start is skipped. A `#` at the start of
/// a line or after a space or tab starts a comment; a `#` inside a word makes the line unreadable.
/// Outside comments a line holds ASCII words separated by spaces and tabs. A line is read as:
/// - an address, a sink address and one or more names (`0.0.0.0 ads.example.com`), as in a hosts
///   file: each name becomes a host entry, exactly that name. The sink addresses are `0.0.0.0`,
///   `127.0.0.1`, `::` and `::1`; a line mapping names to any other address redirects rather
///   than blocks, so it is refused. Standard local names (`localhost`, `broadcasthost`,
///   `ip6-allnodes` and the like) are left out, and a line of nothing else is skipped quietly.
/// - one name (`example.com`): a domain entry, the name and every subdomain of it.
/// - one address or CIDR range (`192.0.2.0/24`, `2001:db8::/32`): an IP range entry. A range
///   with bits set past its prefix (`192.0.2.77/24`) is refused rather than widened to the block.
/// Names are refused as `BlocklistEntry` refuses them, and also when they have a single label:
/// one label from a list is a local name or a whole top-level domain, never an ad server.
package struct BlocklistFile: Sendable {
  /// The largest input read, in bytes.
  package static let maxBytes = 64 << 20
  /// The longest line read, in bytes, before its line ending. Longer lines are refused whole.
  package static let maxLineBytes = 4096
  /// The most entries one input may hold.
  package static let maxEntries = 2_000_000
  /// How many refused lines are kept in `refusedLines`; `refusedLineCount` counts them all.
  package static let maxRefusedLinesKept = 1000

  /// The entries, in the order they appear; a name on several lines appears several times.
  package private(set) var entries: [BlocklistEntry] = []
  /// The first `maxRefusedLinesKept` refused lines.
  package private(set) var refusedLines: [RefusedLine] = []
  /// How many lines were refused.
  package private(set) var refusedLineCount = 0

  /// A line that gave no entries, and why.
  package struct RefusedLine: Hashable, Sendable {
    /// Counted from 1.
    package let number: Int
    package let reason: Reason

    package init(number: Int, reason: Reason) {
      self.number = number
      self.reason = reason
    }
  }

  package enum Reason: Hashable, Sendable {
    /// Longer than `maxLineBytes`.
    case tooLong
    /// Holds a control character, a non-ASCII byte or a `#` inside a word outside a comment.
    case notText
    /// A hosts line whose address is not a sink address.
    case notABlockingAddress
    /// A sink address without a name, such as `0.0.0.0` alone.
    case missingName
    /// A word that is neither an address nor a name `BlocklistEntry` accepts.
    case invalidName
    /// A name of one label, such as `com` or `localserver`.
    case singleLabel
    /// Looks like an address or range but is not one.
    case invalidAddress
    /// A CIDR range with bits set past its prefix.
    case hostBitsSet
    /// Several words not starting with an address.
    case unrecognized
  }

  /// Why a whole input was refused.
  package enum Refusal: Error, Hashable, Sendable {
    /// More than `maxBytes`.
    case tooLarge
    /// More than `maxEntries`.
    case tooManyEntries
    /// Starts with a UTF-16 or UTF-32 byte order mark.
    case notUTF8
  }

  package init(_ text: String, maxEntries: Int = BlocklistFile.maxEntries) throws(Refusal) {
    try self.init(Array(text.utf8), maxEntries: maxEntries)
  }

  /// Reads `bytes`, refusing them whole when they hold more than `maxEntries` entries.
  package init(_ bytes: [UInt8], maxEntries: Int = BlocklistFile.maxEntries) throws(Refusal) {
    guard bytes.count <= Self.maxBytes else { throw .tooLarge }
    if bytes.starts(with: [0xFF, 0xFE]) || bytes.starts(with: [0xFE, 0xFF])
      || bytes.starts(with: [0, 0, 0xFE, 0xFF])
    {
      throw .notUTF8
    }
    var start = bytes.starts(with: [0xEF, 0xBB, 0xBF]) ? 3 : 0
    var number = 0
    while start < bytes.count {
      number += 1
      let newline = bytes[start...].firstIndex(of: Byte.newline) ?? bytes.count
      var end = newline
      if end > start && bytes[end - 1] == Byte.carriageReturn { end -= 1 }
      if end - start > Self.maxLineBytes {
        refuse(number, .tooLong)
      } else {
        switch Self.read(bytes[start..<end]) {
        case .entries(let found):
          guard entries.count + found.count <= maxEntries else { throw .tooManyEntries }
          entries.append(contentsOf: found)
        case .refused(let reason):
          refuse(number, reason)
        }
      }
      start = newline + 1
    }
  }

  private mutating func refuse(_ number: Int, _ reason: Reason) {
    refusedLineCount += 1
    if refusedLines.count < Self.maxRefusedLinesKept {
      refusedLines.append(RefusedLine(number: number, reason: reason))
    }
  }

  private enum Line {
    case entries([BlocklistEntry])
    case refused(Reason)
  }

  private static func read(_ line: ArraySlice<UInt8>) -> Line {
    var words: [ArraySlice<UInt8>] = []
    var wordStart: Int? = nil
    for index in line.indices {
      let byte = line[index]
      if byte == Byte.space || byte == Byte.tab {
        if let start = wordStart { words.append(line[start..<index]) }
        wordStart = nil
      } else if byte == Byte.hash && wordStart == nil {
        break
      } else if byte < 0x20 || byte >= 0x7F || byte == Byte.hash {
        return .refused(.notText)
      } else if wordStart == nil {
        wordStart = index
      }
    }
    if let start = wordStart { words.append(line[start...]) }
    guard let first = words.first else { return .entries([]) }
    let text = String(decoding: first, as: UTF8.self)
    if words.count == 1 {
      return readAlone(text)
    }
    let names = words.dropFirst().map { String(decoding: $0, as: UTF8.self) }
    let unlisted = names.filter { !localNames.contains($0.lowercased()) }
    guard let address = InternetAddress(text) else {
      // A stock hosts file names loopback with a zone, such as `fe80::1%lo0 localhost`.
      let withoutZone = String(text.prefix { $0 != "%" })
      return unlisted.isEmpty && looksLikeAddress(withoutZone)
        ? .entries([]) : .refused(.unrecognized)
    }
    guard sinkAddresses.contains(address) else {
      return unlisted.isEmpty ? .entries([]) : .refused(.notABlockingAddress)
    }
    var found: [BlocklistEntry] = []
    for name in unlisted {
      if let reason = refusal(ofName: name) { return .refused(reason) }
      found.append(BlocklistEntry(checked: .host(DNSName(name))))
    }
    return .entries(found)
  }

  /// One word on its own line: an address, a range or a domain.
  private static func readAlone(_ word: String) -> Line {
    if looksLikeAddress(word) {
      guard let range = IPRange(word) else { return .refused(.invalidAddress) }
      let address = word.split(separator: "/", maxSplits: 1)[0]
      if InternetAddress(address) != range.network { return .refused(.hostBitsSet) }
      if range.prefixLength == range.network.bitWidth && sinkAddresses.contains(range.network) {
        return .refused(.missingName)
      }
      return .entries([BlocklistEntry(ip: range)])
    }
    if let reason = refusal(ofName: word) { return .refused(reason) }
    return .entries([BlocklistEntry(checked: .domain(DNSName(word)))])
  }

  private static func refusal(ofName name: String) -> Reason? {
    if BlocklistEntry.flaw(inName: name) != nil { return .invalidName }
    if Hostname.labelCount(name) < 2 { return .singleLabel }
    return nil
  }

  /// Digits, dots and slashes only, or hex digits, dots, slashes and at least one colon. No name
  /// looks like that: a name's last label is never all digits and a name never holds a colon.
  private static func looksLikeAddress(_ word: String) -> Bool {
    let isIPv6 = word.utf8.contains(UInt8(ascii: ":"))
    return !word.isEmpty
      && word.utf8.allSatisfy { byte in
        byte == Hostname.dot || byte == UInt8(ascii: "/")
          || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
          || (isIPv6 && (byte == UInt8(ascii: ":") || Character(Unicode.Scalar(byte)).isHexDigit))
      }
  }

  private static let sinkAddresses: Set<InternetAddress> = [
    .v4(0), .v4(0x7F00_0001), .v6(0), .v6(1),
  ]

  /// Names a stock hosts file gives the machine itself.
  private static let localNames: Set<String> = [
    "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
    "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
    "ip6-allhosts", "0.0.0.0",
  ]

  private enum Byte {
    static let newline = UInt8(ascii: "\n")
    static let carriageReturn = UInt8(ascii: "\r")
    static let space = UInt8(ascii: " ")
    static let tab = UInt8(ascii: "\t")
    static let hash = UInt8(ascii: "#")
  }
}
