/// The version of the system extension: the short version and the build, as macOS describes an
/// installed copy ("1.0 (9)") and as the extension bundled in the app declares them.
///
/// Ordered by build, then by short version, each compared as dot-separated numbers. Text that is
/// not numbers is no version, so nothing is ever decided from it.
public struct ExtensionVersion: Equatable, Comparable, Sendable {
  public let short: String
  public let build: String
  private let key: [Int]

  public init?(short: String, build: String) {
    guard let buildNumbers = Self.numbers(build), let shortNumbers = Self.numbers(short) else {
      return nil
    }
    self.short = short
    self.build = build
    key = Self.padded(buildNumbers) + Self.padded(shortNumbers)
  }

  /// Reads "short (build)", the form `SetupProgress.Copy.version` has.
  public init?(described text: String) {
    guard text.hasSuffix(")"), let open = text.lastIndex(of: "(") else { return nil }
    let short = String(text[..<open].reversed().drop(while: { $0 == " " }).reversed())
    let build = text[text.index(after: open)..<text.index(before: text.endIndex)]
    self.init(short: short, build: String(build))
  }

  public static func < (lhs: Self, rhs: Self) -> Bool { lhs.key.lexicographicallyPrecedes(rhs.key) }

  private static func numbers(_ text: String) -> [Int]? {
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    guard !parts.isEmpty, parts.count <= 4 else { return nil }
    var numbers: [Int] = []
    for part in parts {
      guard !part.isEmpty, part.count <= 9, part.allSatisfy(\.isASCIIDigit), let n = Int(part)
      else { return nil }
      numbers.append(n)
    }
    return numbers
  }

  /// Four numbers each, so builds and short versions of different lengths compare by value.
  private static func padded(_ numbers: [Int]) -> [Int] {
    numbers + Array(repeating: 0, count: 4 - numbers.count)
  }
}

extension Character {
  fileprivate var isASCIIDigit: Bool { ("0"..."9").contains(self) }
}
