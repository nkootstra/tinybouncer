import Testing
import TinyBouncerCore

struct BlocklistFileCase: Sendable, CustomTestStringConvertible {
  let name: String
  let text: String
  let entries: [BlocklistEntry]
  let refused: [Int: BlocklistFile.Reason]

  init(
    _ name: String, _ text: String, _ entries: [BlocklistEntry] = [],
    refused: [Int: BlocklistFile.Reason] = [:]
  ) {
    self.name = name
    self.text = text
    self.entries = entries
    self.refused = refused
  }

  var testDescription: String { name }
}

@Test(arguments: [
  BlocklistFileCase(
    "hosts line with 0.0.0.0", "0.0.0.0 ads.example.com", [host("ads.example.com")]),
  BlocklistFileCase(
    "hosts line with several names", "127.0.0.1\tads.example.com  track.example.net",
    [host("ads.example.com"), host("track.example.net")]),
  BlocklistFileCase(
    "hosts lines with IPv6 sinks", ":: ads.example.com\n::1 track.example.net",
    [host("ads.example.com"), host("track.example.net")]),
  BlocklistFileCase(
    "inline comment", "0.0.0.0 ads.example.com # tracker", [host("ads.example.com")]),
  BlocklistFileCase(
    "domain line, canonical form", "  Ads.Example.COM.  ", [domain("ads.example.com")]),
  BlocklistFileCase(
    "ranges and addresses", "192.0.2.0/24\n2001:db8::/32\n198.51.100.7\n2001:db8::1",
    [ip("192.0.2.0/24"), ip("2001:db8::/32"), ip("198.51.100.7"), ip("2001:db8::1")]),
  BlocklistFileCase("range with host bits", "192.0.2.77/24", refused: [1: .hostBitsSet]),
  BlocklistFileCase(
    "IPv6 range with host bits", "2001:db8::1/32", refused: [1: .hostBitsSet]),
  BlocklistFileCase("octet out of range", "192.0.2.256", refused: [1: .invalidAddress]),
  BlocklistFileCase("five octets", "192.0.2.1.5", refused: [1: .invalidAddress]),
  BlocklistFileCase("prefix too long", "192.0.2.0/33", refused: [1: .invalidAddress]),
  BlocklistFileCase("bad IPv6", "2001:db8:::1", refused: [1: .invalidAddress]),
  BlocklistFileCase(
    "sink addresses alone", "0.0.0.0\n127.0.0.1\n::\n::1",
    refused: [1: .missingName, 2: .missingName, 3: .missingName, 4: .missingName]),
  BlocklistFileCase(
    "hosts line redirecting elsewhere", "192.0.2.1 ads.example.com",
    refused: [1: .notABlockingAddress]),
  BlocklistFileCase(
    "stock hosts lines are skipped quietly",
    """
    ##
    # Host Database
    ##
    127.0.0.1\tlocalhost
    255.255.255.255\tbroadcasthost
    ::1             localhost
    fe80::1%lo0\tlocalhost
    0.0.0.0 0.0.0.0
    127.0.0.1 localhost.localdomain local
    ff02::1 ip6-allnodes
    """),
  BlocklistFileCase(
    "local names are dropped from a hosts line", "127.0.0.1 localhost ads.example.com",
    [host("ads.example.com")]),
  BlocklistFileCase("single label", "com", refused: [1: .singleLabel]),
  BlocklistFileCase("single label on a hosts line", "0.0.0.0 ads", refused: [1: .singleLabel]),
  BlocklistFileCase(
    "one bad name refuses the whole hosts line", "0.0.0.0 ads.example.com bad_name!.test",
    refused: [1: .invalidName]),
  BlocklistFileCase("wildcard", "*.example.com", refused: [1: .invalidName]),
  BlocklistFileCase("leading dot", ".example.com", refused: [1: .invalidName]),
  BlocklistFileCase("empty label", "ads..example.com", refused: [1: .invalidName]),
  BlocklistFileCase("URL", "https://ads.example.com/", refused: [1: .invalidName]),
  BlocklistFileCase("filter syntax", "||ads.example.com^", refused: [1: .invalidName]),
  BlocklistFileCase("numeric top-level label", "ads.example.123", refused: [1: .invalidName]),
  BlocklistFileCase(
    "hash inside a word", "com#x.example.net", refused: [1: .notText]),
  BlocklistFileCase(
    "two names without an address", "ads.example.com track.example.net",
    refused: [1: .unrecognized]),
  BlocklistFileCase("blank and comment lines", "\n   \t \n# only a comment\n#\n"),
  BlocklistFileCase(
    "CRLF line endings", "ads.example.com\r\n0.0.0.0 track.example.net\r\n",
    [domain("ads.example.com"), host("track.example.net")]),
  BlocklistFileCase(
    "a bare CR inside a line", "ads.example.com\rtrack.example.net", refused: [1: .notText]),
  BlocklistFileCase(
    "UTF-8 byte order mark", "\u{FEFF}ads.example.com", [domain("ads.example.com")]),
  BlocklistFileCase(
    "non-ASCII outside a comment", "b\u{FC}cher.test", refused: [1: .notText]),
  BlocklistFileCase(
    "non-ASCII inside a comment", "ads.example.com # \u{FC}ber", [domain("ads.example.com")]),
  BlocklistFileCase("NUL", "ads.example.com\0", refused: [1: .notText]),
  BlocklistFileCase(
    "terminal escape", "ads.\u{1B}[31mexample.com", refused: [1: .notText]),
  BlocklistFileCase(
    "line numbers count every line",
    "ads.example.com\n\n# comment\nnot a line\n192.0.2.0/24",
    [domain("ads.example.com"), ip("192.0.2.0/24")], refused: [4: .unrecognized]),
])
func readsBlocklistLines(_ test: BlocklistFileCase) throws {
  let file = try BlocklistFile(test.text)
  #expect(file.entries == test.entries)
  let refused = Dictionary(uniqueKeysWithValues: file.refusedLines.map { ($0.number, $0.reason) })
  #expect(refused == test.refused)
  #expect(file.refusedLineCount == test.refused.count)
}

// MARK: Hostile input

@Test func anOverlongLineIsRefusedWholeNotShortened() throws {
  // Cut at the cap, this hosts line would end in `example.com`, a parent of every name on it.
  var line = "0.0.0.0"
  while line.utf8.count < BlocklistFile.maxLineBytes - 20 { line += " ads.example.com" }
  line += " track.example.com"
  #expect(line.utf8.count > BlocklistFile.maxLineBytes)
  let file = try BlocklistFile(line + "\nads.example.net")
  #expect(file.entries == [domain("ads.example.net")])
  #expect(file.refusedLines == [BlocklistFile.RefusedLine(number: 1, reason: .tooLong)])
}

@Test func aLineAtTheCapIsRead() throws {
  var line = "0.0.0.0"
  while BlocklistFile.maxLineBytes - line.utf8.count > 69 { line += " a.test" }
  let last =
    String(repeating: "b", count: BlocklistFile.maxLineBytes - line.utf8.count - 6) + ".test"
  line += " " + last
  #expect(line.utf8.count == BlocklistFile.maxLineBytes)
  let file = try BlocklistFile(line + "\r\n")
  #expect(file.refusedLineCount == 0)
  #expect(file.entries.last == host(last))
  #expect(try BlocklistFile(line + "b").refusedLines.map(\.reason) == [.tooLong])
}

@Test func millionsOfDotsAreOneRefusedLine() throws {
  let file = try BlocklistFile(String(repeating: ".", count: 3_000_000) + "\nads.example.com")
  #expect(file.entries == [domain("ads.example.com")])
  #expect(file.refusedLines == [BlocklistFile.RefusedLine(number: 1, reason: .tooLong)])
}

@Test func manyRefusedLinesAreCountedButFewKept() throws {
  let file = try BlocklistFile(String(repeating: "a..b\n", count: 200_000))
  #expect(file.entries.isEmpty)
  #expect(file.refusedLineCount == 200_000)
  #expect(file.refusedLines.count == BlocklistFile.maxRefusedLinesKept)
  #expect(file.refusedLines.last?.number == BlocklistFile.maxRefusedLinesKept)
}

@Test func nulsAndControlBytesAreRefusedLines() throws {
  let file = try BlocklistFile([UInt8](repeating: 0, count: 100) + Array("\n\u{7}\n".utf8))
  #expect(file.entries.isEmpty)
  #expect(file.refusedLines.map(\.reason) == [.notText, .notText])
}

private let otherEncodings: [(String, [UInt8])] = [
  ("Latin-1", [0x62, 0xFC, 0x63, 0x68, 0x65, 0x72, 0x2E, 0x74, 0x65, 0x73, 0x74]),
  ("overlong UTF-8", [0x61, 0xC0, 0xAE, 0x74, 0x65, 0x73, 0x74]),
  ("UTF-16 without a byte order mark", utf16LittleEndian("a.test")),
]

private func utf16LittleEndian(_ text: String) -> [UInt8] {
  text.utf16.flatMap { unit -> [UInt8] in [UInt8(truncatingIfNeeded: unit), UInt8(unit >> 8)] }
}

@Test(arguments: otherEncodings)
func otherEncodingsAreRefusedLines(_ name: String, bytes: [UInt8]) throws {
  let file = try BlocklistFile(bytes + Array("\nads.example.com".utf8))
  #expect(file.entries == [domain("ads.example.com")])
  #expect(file.refusedLines.map(\.reason) == [.notText])
}

@Test(arguments: [[0xFF, 0xFE], [0xFE, 0xFF], [0, 0, 0xFE, 0xFF]] as [[UInt8]])
func utf16And32AreRefusedWhole(_ mark: [UInt8]) {
  #expect(throws: BlocklistFile.Refusal.notUTF8) {
    try BlocklistFile(mark + utf16LittleEndian("ads.example.com"))
  }
}

@Test func inputOverTheByteCapIsRefusedWhole() throws {
  // One overlong line, so the test spends its time on the cap and not on millions of lines.
  var bytes = [UInt8](repeating: UInt8(ascii: "a"), count: BlocklistFile.maxBytes)
  #expect(try BlocklistFile(bytes).refusedLines.map(\.reason) == [.tooLong])
  bytes.append(UInt8(ascii: "a"))
  #expect(throws: BlocklistFile.Refusal.tooLarge) { try BlocklistFile(bytes) }
}

@Test func inputOverTheEntryCapIsRefusedWhole() throws {
  let text = "0.0.0.0 a.test b.test\nc.test\n"
  #expect(try BlocklistFile(text, maxEntries: 3).entries.count == 3)
  #expect(throws: BlocklistFile.Refusal.tooManyEntries) {
    try BlocklistFile(text + "d.test", maxEntries: 3)
  }
}

/// Every name the reader returns is written out in the input, so no line was shortened or
/// guessed into a name it does not hold.
@Test(arguments: 0..<100)
func randomBytesNeverInventNames(seed: UInt64) throws {
  var generator = SeededGenerator(state: seed)
  let alphabet = Array("ab.:/#0 \t\r\n".utf8) + [0, 0xFF, 0xC3, 0xBC, UInt8(ascii: "*")]
  let bytes = (0..<Int.random(in: 0...2000, using: &generator)).map { _ in
    alphabet.randomElement(using: &generator)!
  }
  let file = try BlocklistFile(bytes)
  let words = Set(
    bytes.split(whereSeparator: { [0x20, 0x09, 0x0A, 0x0D].contains($0) }).map {
      String(decoding: $0, as: UTF8.self)
    })
  for entry in file.entries {
    switch entry.remote {
    case .host(let name), .domain(let name):
      #expect(words.contains(name.text) || words.contains(name.text + "."), "seed \(seed)")
    case .ip(let range):
      #expect(words.contains { IPRange($0) == range }, "seed \(seed)")
    default:
      Issue.record("seed \(seed): unexpected entry \(entry)")
    }
  }
}
