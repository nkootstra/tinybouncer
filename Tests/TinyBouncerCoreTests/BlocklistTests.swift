import Testing
import TinyBouncerCore

func host(_ name: String) -> BlocklistEntry { BlocklistEntry(host: name)! }
func domain(_ name: String) -> BlocklistEntry { BlocklistEntry(domain: name)! }
func ip(_ text: String) -> BlocklistEntry { BlocklistEntry(ip: IPRange(text)!) }

struct BlocklistCase: Sendable, CustomTestStringConvertible {
  let name: String
  let entries: [BlocklistEntry]
  let connection: ConnectionAttempt
  let match: BlocklistEntry?

  init(
    _ name: String, _ entries: [BlocklistEntry], _ connection: ConnectionAttempt,
    _ match: BlocklistEntry?
  ) {
    self.name = name
    self.entries = entries
    self.connection = connection
    self.match = match
  }

  var testDescription: String { name }
}

private let longPrefix = String(repeating: "a.", count: 150)
/// 253 bytes, as long as a name can be.
private let longestName = String(repeating: "a.", count: 124) + "test1"

@Test(arguments: [
  BlocklistCase(
    "host covers its name", [host("ads.example.com")], connection(host: "ads.example.com"),
    host("ads.example.com")),
  BlocklistCase(
    "host does not cover a subdomain", [host("example.com")], connection(host: "a.example.com"),
    nil),
  BlocklistCase(
    "domain covers itself", [domain("example.com")], connection(host: "example.com"),
    domain("example.com")),
  BlocklistCase(
    "domain covers a deep subdomain", [domain("example.com")],
    connection(host: "a.b.c.example.com"), domain("example.com")),
  BlocklistCase(
    "domain is matched by whole labels", [domain("example.com")],
    connection(host: "notexample.com"), nil),
  BlocklistCase(
    "domain does not cover its parent", [domain("a.example.com")],
    connection(host: "example.com"), nil),
  BlocklistCase(
    "case and one trailing dot are ignored", [host("ADS.Example.com.")],
    connection(host: "ads.EXAMPLE.com."), host("ads.example.com")),
  BlocklistCase(
    "a second trailing dot is part of the name", [domain("example.com")],
    connection(host: "example.com.."), nil),
  BlocklistCase(
    "a leading dot starts an empty label", [domain("example.com")],
    connection(host: ".example.com"), domain("example.com")),
  BlocklistCase(
    "an empty hostname matches nothing", [domain("example.com")], connection(host: ""), nil),
  BlocklistCase(
    "non-ASCII bytes match nothing", [domain("example.com")],
    connection(host: "b\u{FC}cher.test"), nil),
  BlocklistCase(
    "a name longer than any entry still matches its domain", [domain("example.com")],
    connection(host: longPrefix + "example.com"), domain("example.com")),
  BlocklistCase(
    "the longest possible domain covers its subdomains", [domain(longestName)],
    connection(host: longPrefix + longestName), domain(longestName)),
  BlocklistCase(
    "a name longer than any entry matches no host", [host("a.example.com")],
    connection(host: longPrefix + "example.com"), nil),
  BlocklistCase(
    "a host entry wins over a domain", [domain("example.com"), host("ads.example.com")],
    connection(host: "ads.example.com"), host("ads.example.com")),
  BlocklistCase(
    "the longest domain wins", [domain("example.com"), domain("ads.example.com")],
    connection(host: "x.ads.example.com"), domain("ads.example.com")),
  BlocklistCase(
    "a name wins over an address", [ip("192.0.2.0/24"), domain("example.com")],
    connection(host: "example.com", ip: "192.0.2.1"), domain("example.com")),
  BlocklistCase(
    "an address matches when the name does not", [ip("192.0.2.0/24"), domain("example.net")],
    connection(host: "example.com", ip: "192.0.2.1"), ip("192.0.2.0/24")),
  BlocklistCase(
    "IPv4 range stops at its boundary", [ip("192.0.2.0/24")], connection(ip: "192.0.3.0"), nil),
  BlocklistCase(
    "the longest IPv4 range wins", [ip("192.0.2.0/24"), ip("192.0.2.0/28"), ip("0.0.0.0/0")],
    connection(ip: "192.0.2.9"), ip("192.0.2.0/28")),
  BlocklistCase(
    "a single address is a full-length range", [ip("192.0.2.9")], connection(ip: "192.0.2.9"),
    ip("192.0.2.9/32")),
  BlocklistCase(
    "/0 covers every IPv4 address", [ip("0.0.0.0/0")], connection(ip: "203.0.113.4"),
    ip("0.0.0.0/0")),
  BlocklistCase(
    "an IPv4 range never covers a plain IPv6 address", [ip("0.0.0.0/0")],
    connection(ip: "2001:db8::1"), nil),
  BlocklistCase(
    "IPv6 range covers its last address", [ip("2001:db8::/48")],
    connection(ip: "2001:db8:0:ffff:ffff:ffff:ffff:ffff"), ip("2001:db8::/48")),
  BlocklistCase(
    "IPv6 range stops at its boundary", [ip("2001:db8::/48")], connection(ip: "2001:db8:1::"),
    nil),
  BlocklistCase(
    "an IPv4 range covers an IPv4-mapped address", [ip("192.0.2.0/24")],
    connection(ip: "::ffff:192.0.2.9"), ip("192.0.2.0/24")),
  BlocklistCase(
    "an IPv6 range wins over the mapped IPv4 range", [ip("192.0.2.9"), ip("::ffff:0:0/96")],
    connection(ip: "::ffff:192.0.2.9"), ip("::ffff:0:0/96")),
  BlocklistCase(
    "an IPv4-mapped range does not cover a plain IPv4 address", [ip("::ffff:0:0/96")],
    connection(ip: "192.0.2.9"), nil),
  BlocklistCase(
    "/0 covers every IPv6 address", [ip("::/0")], connection(ip: "2001:db8::5"), ip("::/0")),
  BlocklistCase("an empty list matches nothing", [], connection(host: "example.com"), nil),
])
func blocklistMatching(_ test: BlocklistCase) {
  #expect(Blocklist(test.entries).match(test.connection) == test.match)
}

@Test(arguments: [
  ("example.com", true), ("Example.COM.", true), ("_dmarc.example.com", true),
  ("xn--bcher-kva.test", true), ("a-b.example.net", true),
  ("b\u{FC}cher.test", false), ("", false), (".", false), ("a..example.com", false),
  (".example.com", false), ("example.com..", false), ("*.example.com", false),
  ("ex ample.com", false), ("example.com\0", false), ("192.0.2.1", false), ("192.0.2.256", false),
  (String(repeating: "a", count: 64) + ".test", false),
  (String(repeating: "a.", count: 125) + "test", false),
  (String(repeating: "a.", count: 124) + "test", true),
])
func entryNames(_ name: String, accepted: Bool) {
  #expect((BlocklistEntry(host: name) != nil) == accepted)
  #expect((BlocklistEntry(domain: name) != nil) == accepted)
}

@Test func entriesAreCanonicalAndCountedOnce() {
  #expect(host("ADS.example.com.") == host("ads.example.com"))
  #expect(host("example.com") != domain("example.com"))
  let blocklist = Blocklist([
    host("Example.com"), host("example.com."), domain("example.com"), ip("192.0.2.77/24"),
    ip("192.0.2.0/24"), ip("2001:db8::/32"), ip("2001:db8::/32"),
  ])
  #expect(blocklist.count == 4)
}

// MARK: Agreement with the rule criteria

private let labels = ["a", "ads", "example", "_dmarc", "xn--bcher-kva", "www", "test"]
private let topLevel = ["test", "invalid", "example.com", "example.net"]

private func randomName(_ generator: inout SeededGenerator) -> String {
  let depth = Int.random(in: 0...3, using: &generator)
  let parts = (0..<depth).map { _ in labels.randomElement(using: &generator)! }
  return (parts + [topLevel.randomElement(using: &generator)!]).joined(separator: ".")
}

/// Queried names are not checked, so mangle them the ways a hostname from the wire can be.
private func randomHostname(_ generator: inout SeededGenerator) -> String? {
  let name = randomName(&generator)
  switch Int.random(in: 0..<14, using: &generator) {
  case 0: return nil
  case 1: return name.uppercased()
  case 2: return name + "."
  case 3: return name + ".."
  case 4: return "." + name
  case 5: return "not" + name
  case 6: return name.replacingFirstDot(with: "..")
  case 7: return "\u{FC}." + name
  case 8: return longPrefix + name
  case 9: return String(repeating: "b", count: 260) + "." + name
  case 10: return ["", ".", ".."].randomElement(using: &generator)!
  default: return name
  }
}

private let ipv4Pool = ["192.0.2.0", "192.0.2.7", "198.51.100.200", "203.0.113.4", "0.0.0.0"]
private let ipv6Pool = ["2001:db8::", "2001:db8::7", "2001:db8:1::1", "::ffff:192.0.2.7", "::"]

private func randomAddress(_ generator: inout SeededGenerator) -> String? {
  switch Int.random(in: 0..<3, using: &generator) {
  case 0: nil
  case 1: ipv4Pool.randomElement(using: &generator)!
  default: ipv6Pool.randomElement(using: &generator)!
  }
}

private func randomEntry(_ generator: inout SeededGenerator) -> BlocklistEntry {
  switch Int.random(in: 0..<4, using: &generator) {
  case 0: return host(randomName(&generator))
  case 1: return domain(randomName(&generator))
  case 2:
    let prefix = [0, 8, 16, 24, 28, 32].randomElement(using: &generator)!
    return ip("\(ipv4Pool.randomElement(using: &generator)!)/\(prefix)")
  default:
    let prefix = [0, 32, 48, 96, 120, 128].randomElement(using: &generator)!
    return ip("\(ipv6Pool.randomElement(using: &generator)!)/\(prefix)")
  }
}

/// The most specific entry, as `Blocklist.match` documents it, found by a linear scan over the
/// rule criteria.
private func naiveMatch(
  _ entries: [(entry: BlocklistEntry, criteria: RuleDefinition)], _ connection: ConnectionAttempt
) -> BlocklistEntry? {
  func rank(_ entry: BlocklistEntry) -> (Int, Int) {
    switch entry.remote {
    case .host: (3, 0)
    case .domain(let name): (2, name.text.utf8.count)
    case .ip(let range):
      (range.network.isIPv4 == connection.remoteAddress?.isIPv4 ? 1 : 0, range.prefixLength)
    default: (-1, 0)
    }
  }
  return entries.filter { $0.criteria.matches(connection) }.map(\.entry)
    .max { rank($0) < rank($1) }
}

/// Every tenth seed builds a few hundred entries, so the name tables grow past their first size.
@Test(arguments: 0..<200)
func blocklistAgreesWithTheRuleCriteria(seed: UInt64) {
  var generator = SeededGenerator(state: seed)
  let count = seed % 10 == 0 ? 400 : Int.random(in: 0...12, using: &generator)
  let entries = (0..<count).map { _ in randomEntry(&generator) }
  let criteria = entries.map { (entry: $0, criteria: rule(remote: $0.remote).definition) }
  let blocklist = Blocklist(entries)
  for _ in 0..<50 {
    let attempt = connection(
      host: randomHostname(&generator), ip: randomAddress(&generator))
    #expect(
      blocklist.match(attempt) == naiveMatch(criteria, attempt),
      "seed \(seed): \(attempt.remoteHostname ?? "-") \(attempt.remoteAddress.map(\.description) ?? "-")"
    )
  }
}

extension InternetAddress {
  fileprivate var isIPv4: Bool {
    if case .v4 = self { true } else { false }
  }
}

extension String {
  fileprivate func replacingFirstDot(with replacement: String) -> String {
    guard let dot = firstIndex(of: ".") else { return self }
    return String(self[..<dot]) + replacement + String(self[index(after: dot)...])
  }
}
