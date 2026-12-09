/// One entry of a blocklist: an exact host, a domain with its subdomains, or an IP range. Each
/// covers exactly the connections the `RemoteMatch` of the same kind covers (`remote`).
///
/// Names are kept as `DNSName` keeps them: ASCII letters lowercased and one trailing dot dropped,
/// so `Example.COM.` and `example.com` are the same entry. A name is refused, not repaired, when no
/// connection's hostname can be it or lie within it, or when it reads as an IP address:
/// - non-ASCII text, including an internationalized name not written in punycode (`xn--…`),
/// - an empty name, an empty label (`a..example.com`, `.example.com`) or a second trailing dot,
/// - a name over 253 bytes or a label over 63,
/// - a `*` wildcard (a domain entry already covers every subdomain),
/// - a last label of digits only, such as `192.0.2.256`: no top-level domain is numeric, and a
///   failed IP address must not become a name.
package struct BlocklistEntry: Hashable, Sendable {
  /// The rule criterion that covers the same connections as this entry.
  package let remote: RemoteMatch

  /// An entry for exactly `name`, not its subdomains; nil when `name` cannot be a hostname.
  package init?(host name: String) {
    guard Self.flaw(inName: name) == nil else { return nil }
    remote = .host(DNSName(name))
  }

  /// An entry for `name` and every subdomain of it, by whole labels; nil when `name` cannot be a
  /// hostname.
  package init?(domain name: String) {
    guard Self.flaw(inName: name) == nil else { return nil }
    remote = .domain(DNSName(name))
  }

  /// An entry for every address in `range`, IPv4 or IPv6.
  package init(ip range: IPRange) {
    remote = .ip(range)
  }

  /// For names read back from a compiled blocklist, which were checked when it was built.
  fileprivate init(checked remote: RemoteMatch) {
    self.remote = remote
  }

  /// Why `name` cannot be an entry's name, or nil when it can.
  static func flaw(inName name: String) -> String? {
    if let flaw = Hostname.flaw(
      in: name, wildcardHint: "Wildcards are not allowed; a domain entry covers its subdomains")
    {
      return flaw
    }
    let labels = Hostname.trimmed(name).split(
      separator: Hostname.dot, omittingEmptySubsequences: false)
    if labels.last!.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) {
      return "The last label is a number, so this is not a hostname"
    }
    return nil
  }
}

/// A compiled set of blocklist entries that says which entry, if any, covers a connection's
/// remote end. Immutable once built; built in time linear in the number of entries.
///
/// Hosts and domains live in two hash tables over buffers of name bytes; a lookup hashes the
/// queried name once, from its last byte towards its first, and probes at each label boundary, so
/// a miss allocates nothing and a hit allocates at most the matched name. Hashing uses the standard
/// library's per-process seeded hasher, so a list crafted to collide cannot make building slow.
/// IP ranges are kept in one set of networks per prefix length.
///
/// A queried hostname is not checked: it is compared as the rule criteria compare it (one trailing
/// dot dropped, ASCII case ignored, other bytes as they are), so a name no entry can equal, such
/// as one with non-ASCII bytes, simply matches nothing.
package struct Blocklist: Sendable {
  private let hosts: NameTable
  private let domains: NameTable
  private let ipv4: [Networks<UInt32>]
  private let ipv6: [Networks<UInt128>]

  /// The number of distinct entries; duplicates are kept once.
  package let count: Int

  package init(_ entries: some Sequence<BlocklistEntry>) {
    var hosts = NameTable()
    var domains = NameTable()
    var ipv4: [Int: Set<UInt32>] = [:]
    var ipv6: [Int: Set<UInt128>] = [:]
    var count = 0
    for entry in entries {
      let isNew: Bool
      switch entry.remote {
      case .host(let name): isNew = hosts.insert(name.text)
      case .domain(let name): isNew = domains.insert(name.text)
      case .ip(let range):
        switch range.network {
        case .v4(let network):
          isNew = ipv4[range.prefixLength, default: []].insert(network).inserted
        case .v6(let network):
          isNew = ipv6[range.prefixLength, default: []].insert(network).inserted
        }
      case .any, .localNetwork:
        preconditionFailure("A blocklist entry is a host, a domain or an IP range")
      }
      if isNew { count += 1 }
    }
    self.hosts = hosts
    self.domains = domains
    self.ipv4 = ipv4.map(Networks.init).sorted { $0.prefixLength > $1.prefixLength }
    self.ipv6 = ipv6.map(Networks.init).sorted { $0.prefixLength > $1.prefixLength }
    self.count = count
  }

  /// The entry that covers `connection`'s remote end, or nil when none does.
  package func match(_ connection: ConnectionAttempt) -> BlocklistEntry? {
    match(hostname: connection.remoteHostname, address: connection.remoteAddress)
  }

  /// The entry that covers a remote end with this hostname and address, or nil when none does.
  ///
  /// When several do, the most specific wins, so the answer does not depend on the order the
  /// entries came in: a host entry for the hostname, then the longest domain entry, then the
  /// longest range of the address's own family, then the longest IPv4 range that holds the IPv4
  /// address inside an IPv4-mapped IPv6 address.
  package func match(hostname: String?, address: InternetAddress?) -> BlocklistEntry? {
    if let hostname, let entry = match(hostname: hostname) { return entry }
    guard let address else { return nil }
    return match(address: address)
  }

  private func match(hostname: String) -> BlocklistEntry? {
    var hostname = hostname
    return hostname.withUTF8 { bytes in
      var end = bytes.count
      if end > 0 && bytes[end - 1] == Hostname.dot { end -= 1 }
      guard end > 0 else { return nil }
      if end <= NameTable.longestName, let name = hosts.lookup(bytes[..<end]) {
        return BlocklistEntry(checked: .host(DNSName(name)))
      }
      // Probe every suffix that starts a label, shortest first, and keep the longest found. No
      // entry is longer than `longestName`, so the work stops there however long the name is.
      var longest: String? = nil
      var hasher = Hasher()
      var start = end
      while start > 0 {
        let byte = Hostname.lowercased(bytes[start - 1])
        if byte == Hostname.dot, let name = domains.lookup(bytes[start..<end], hasher) {
          longest = name
        }
        if end - start == NameTable.longestName { break }
        hasher.combine(byte)
        start -= 1
      }
      if start == 0, let name = domains.lookup(bytes[..<end], hasher) { longest = name }
      return longest.map { BlocklistEntry(checked: .domain(DNSName($0))) }
    }
  }

  private func match(address: InternetAddress) -> BlocklistEntry? {
    switch address {
    case .v4(let value):
      return Self.longest(value, in: ipv4, as: InternetAddress.v4)
    case .v6(let value):
      if let entry = Self.longest(value, in: ipv6, as: InternetAddress.v6) { return entry }
      guard case .v4(let mapped) = address.mappedIPv4 else { return nil }
      return Self.longest(mapped, in: ipv4, as: InternetAddress.v4)
    }
  }

  private static func longest<Value: FixedWidthInteger & UnsignedInteger>(
    _ value: Value, in tables: [Networks<Value>], as address: (Value) -> InternetAddress
  ) -> BlocklistEntry? {
    // Smart shifts give zero for a shift by the full width, so /0 needs no special case.
    for table in tables {
      let network = value & ~(Value.max >> table.prefixLength)
      if table.networks.contains(network) {
        let range = IPRange(network: address(network), prefixLength: table.prefixLength)!
        return BlocklistEntry(checked: .ip(range))
      }
    }
    return nil
  }
}

/// The networks of one prefix length, already masked.
private struct Networks<Value: Hashable & Sendable>: Sendable {
  let prefixLength: Int
  let networks: Set<Value>

  init(_ element: (key: Int, value: Set<Value>)) {
    prefixLength = element.key
    networks = element.value
  }
}

/// An open-addressing hash table of canonical names, keyed by a hash of a name's bytes taken from
/// its last byte to its first, so a lookup can hash every suffix of a hostname in one pass.
private struct NameTable: Sendable {
  /// The longest name `Hostname.flaw` lets through.
  static let longestName = 253
  private static let empty = UInt32.max

  /// Every name's bytes, one after another; name `i` is `bytes[ends[i - 1]..<ends[i]]`.
  private var bytes: [UInt8] = []
  private var ends: [UInt32] = []
  /// Indices into `ends`, or `empty`; kept at most half full.
  private var slots: [UInt32] = Array(repeating: NameTable.empty, count: 16)

  /// Adds a canonical name; false when it is already there.
  mutating func insert(_ name: String) -> Bool {
    let hash = Self.hash(name.utf8.reversed())
    if find(name.utf8, hash: hash) != nil { return false }
    precondition(bytes.count + name.utf8.count < Int(UInt32.max), "Blocklist names exceed 4 GiB")
    bytes.append(contentsOf: name.utf8)
    ends.append(UInt32(bytes.count))
    if ends.count * 2 > slots.count {
      rehash(capacity: slots.count * 2)
    } else {
      place(ends.count - 1, hash: hash)
    }
    return true
  }

  /// The stored name equal to `name` ignoring ASCII case.
  func lookup(_ name: Slice<UnsafeBufferPointer<UInt8>>) -> String? {
    var hasher = Hasher()
    for byte in name.reversed() { hasher.combine(Hostname.lowercased(byte)) }
    return lookup(name, hasher)
  }

  /// The stored name equal to `name` ignoring ASCII case, where `hasher` has already taken
  /// `name`'s lowercased bytes from last to first.
  func lookup(_ name: Slice<UnsafeBufferPointer<UInt8>>, _ hasher: Hasher) -> String? {
    guard !ends.isEmpty, let index = find(name, hash: hasher.finalize()) else { return nil }
    return String(decoding: bytes[range(of: index)], as: UTF8.self)
  }

  private static func hash(_ bytes: some Sequence<UInt8>) -> Int {
    var hasher = Hasher()
    for byte in bytes { hasher.combine(byte) }
    return hasher.finalize()
  }

  private func find(_ name: some Collection<UInt8>, hash: Int) -> Int? {
    let mask = slots.count - 1
    var slot = hash & mask
    while slots[slot] != Self.empty {
      let index = Int(slots[slot])
      if bytes[range(of: index)].elementsEqual(name, by: { $0 == Hostname.lowercased($1) }) {
        return index
      }
      slot = (slot + 1) & mask
    }
    return nil
  }

  private func range(of index: Int) -> Range<Int> {
    (index == 0 ? 0 : Int(ends[index - 1]))..<Int(ends[index])
  }

  private mutating func place(_ index: Int, hash: Int) {
    let mask = slots.count - 1
    var slot = hash & mask
    while slots[slot] != Self.empty { slot = (slot + 1) & mask }
    slots[slot] = UInt32(index)
  }

  private mutating func rehash(capacity: Int) {
    slots = Array(repeating: Self.empty, count: capacity)
    for index in ends.indices {
      place(index, hash: Self.hash(bytes[range(of: index)].reversed()))
    }
  }
}
