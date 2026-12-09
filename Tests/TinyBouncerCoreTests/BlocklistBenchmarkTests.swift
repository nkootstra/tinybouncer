import Foundation
import Testing
import TinyBouncerCore

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#endif

/// Generated blocklist data: hosts, domains and ranges under reserved names and documentation
/// ranges, the same for a given seed.
private struct GeneratedList {
  var entries: [BlocklistEntry] = []
  var hits: [(hostname: String?, address: InternetAddress?)] = []
  var misses: [(hostname: String?, address: InternetAddress?)] = []

  init(count: Int, lookups: Int, seed: UInt64) {
    var generator = SeededGenerator(state: seed)
    entries.reserveCapacity(count)
    for index in 0..<count {
      switch index % 10 {
      case 0..<6: entries.append(domain(Self.name(&generator)))
      case 6..<9: entries.append(host(Self.name(&generator)))
      default:
        let network = UInt128(0x2001_0db8) << 96 | UInt128(generator.next() & 0xFFFF_FFFF) << 64
        let prefix = [48, 56, 64].randomElement(using: &generator)!
        entries.append(BlocklistEntry(ip: IPRange(network: .v6(network), prefixLength: prefix)!))
      }
    }
    for _ in 0..<lookups {
      switch entries.randomElement(using: &generator)!.remote {
      case .domain(let name): hits.append(("www." + name.text, nil))
      case .host(let name): hits.append((name.text, nil))
      case .ip(let range): hits.append((nil, range.network))
      default: break
      }
      misses.append((Self.name(&generator), .v4(0xC000_0201)))
    }
  }

  private static let letters = Array("abcdefghijklmnopqrstuvwxyz0123456789-".utf8)

  private static func label(_ generator: inout SeededGenerator) -> String {
    let length = Int.random(in: 4...14, using: &generator)
    var bytes = (0..<length).map { _ in letters[Int.random(in: 0..<36, using: &generator)] }
    if length > 6 { bytes[length / 2] = letters[36] }
    return String(decoding: bytes, as: UTF8.self)
  }

  static func name(_ generator: inout SeededGenerator) -> String {
    let depth = Int.random(in: 1...3, using: &generator)
    let labels = (0..<depth).map { _ in label(&generator) }
    return (labels + [["test", "invalid"].randomElement(using: &generator)!])
      .joined(separator: ".")
  }
}

/// A small version of the benchmark that always runs: it checks that the generated hits are all
/// found and that no generated miss matches a host or an address, without timing anything.
@Test func generatedBlocklistFindsEveryHit() {
  let list = GeneratedList(count: 20_000, lookups: 2_000, seed: 7)
  let blocklist = Blocklist(list.entries)
  for hit in list.hits {
    #expect(blocklist.match(hostname: hit.hostname, address: hit.address) != nil)
  }
  for miss in list.misses {
    let entry = blocklist.match(hostname: miss.hostname, address: miss.address)
    #expect(entry == nil || entry?.remote.isDomain == true)
  }
}

/// Builds a one-million-entry blocklist and prints how long building and looking up take. Opt in
/// with `TINYBOUNCER_BENCHMARK=1`, in release for numbers that mean anything:
/// `TINYBOUNCER_BENCHMARK=1 swift test -c release --filter blocklistAtOneMillionEntries`.
/// It asserts only what it finds, never a time, so it cannot be flaky.
@Test(
  .enabled(if: ProcessInfo.processInfo.environment["TINYBOUNCER_BENCHMARK"] == "1"),
  .timeLimit(.minutes(10)))
func blocklistAtOneMillionEntries() {
  let lookups = 200_000
  let list = GeneratedList(count: 1_000_000, lookups: lookups, seed: 1)
  let clock = ContinuousClock()

  let before = residentBytes()
  var blocklist: Blocklist? = nil
  let build = clock.measure { blocklist = Blocklist(list.entries) }
  let memory = residentBytes().map { after in after - (before ?? 0) }
  guard let blocklist else { return }

  var found = 0
  let hits = clock.measure {
    for hit in list.hits where blocklist.match(hostname: hit.hostname, address: hit.address) != nil
    {
      found += 1
    }
  }
  var falseHits = 0
  let misses = clock.measure {
    for miss in list.misses
    where blocklist.match(hostname: miss.hostname, address: miss.address) != nil {
      falseHits += 1
    }
  }

  let text = list.entries.map { entry -> String in
    switch entry.remote {
    case .host(let name): "0.0.0.0 \(name.text)"
    case .domain(let name): name.text
    case .ip(let range): "\(range)"
    default: ""
    }
  }.joined(separator: "\n")
  let read = clock.measure { _ = try? BlocklistFile(text) }

  #expect(found == lookups)
  print(
    """
    blocklist of \(blocklist.count) entries: built in \(build), resident memory grew by \
    \(memory.map { "\($0 / 1_048_576) MiB" } ?? "unknown")
    \(lookups) hits in \(hits) (\(perLookup(hits, lookups))), \(lookups) misses in \(misses) \
    (\(perLookup(misses, lookups)), \(falseHits) matched a generated domain)
    read \(text.utf8.count / 1_048_576) MiB of list text in \(read)
    """)
}

private func perLookup(_ duration: Duration, _ count: Int) -> String {
  let (seconds, attoseconds) = duration.components
  let nanoseconds = Double(seconds) * 1e9 + Double(attoseconds) / 1e9
  return "\(Int(nanoseconds / Double(count))) ns each"
}

/// The process's resident memory, where it is cheap to ask for.
private func residentBytes() -> Int? {
  #if canImport(Darwin)
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(
      MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &info) { pointer in
      pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
      }
    }
    return result == KERN_SUCCESS ? Int(info.resident_size) : nil
  #else
    guard let statm = try? String(contentsOfFile: "/proc/self/statm", encoding: .utf8),
      let pages = statm.split(separator: " ").dropFirst().first.flatMap({ Int($0) })
    else { return nil }
    return pages * Int(sysconf(Int32(_SC_PAGESIZE)))
  #endif
}

extension RemoteMatch {
  fileprivate var isDomain: Bool {
    if case .domain = self { true } else { false }
  }
}
