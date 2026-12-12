import Foundation

/// What the Activity page's search field asks for.
///
/// Words are separated by spaces and all must match. A word is plain text, which matches the
/// program, the app's name, the connection or the destination (so `tcp`, `443` and part of a
/// hostname work), or a token: `app:` (part of the program or the app's name), `host:` (part of the
/// hostname or the address), `port:` (the remote port) or `verdict:` (`allowed`, `dropped`,
/// `alerted` or `wouldDrop`). Case does not matter. A token the filter does not know, or with a
/// value it cannot read, is plain text.
public struct FlowFilter: Equatable, Sendable {
  public enum Term: Equatable, Sendable {
    case text(String)
    case app(String)
    case host(String)
    case port(UInt16)
    case verdict(VerdictBadge.Kind)
  }

  public let terms: [Term]

  public init(parsing text: String) {
    terms = text.split(whereSeparator: \.isWhitespace).map { Self.term(String($0)) }
  }

  public var isEmpty: Bool { terms.isEmpty }

  private static func term(_ word: String) -> Term {
    guard let colon = word.firstIndex(of: ":") else { return .text(word) }
    let key = word[..<colon].lowercased()
    let value = String(word[word.index(after: colon)...])
    guard !value.isEmpty else { return .text(word) }
    switch key {
    case "app": return .app(value)
    case "host": return .host(value)
    case "port": return UInt16(value).map(Term.port) ?? .text(word)
    case "verdict":
      let kind = VerdictBadge.Kind.allCases.first { $0.rawValue.lowercased() == value.lowercased() }
      return kind.map(Term.verdict) ?? .text(word)
    default: return .text(word)
    }
  }

  public func matches(_ row: FlowColumns) -> Bool {
    terms.allSatisfy { term in
      switch term {
      case .text(let text):
        contains(row.program, text) || contains(row.appName, text)
          || contains(row.connection, text) || row.host.contains { contains($0, text) }
      case .app(let text): contains(row.program, text) || contains(row.appName, text)
      case .host(let text): row.host.contains { contains($0, text) }
      case .port(let port): row.port == port
      case .verdict(let kind): row.badge.kind == kind
      }
    }
  }

  private func contains(_ haystack: String, _ needle: String) -> Bool {
    haystack.range(of: needle, options: [.caseInsensitive, .diacriticInsensitive]) != nil
  }

  /// The rows `filter` and `hidden` let through, in order.
  public static func visible(
    _ rows: [FlowColumns], filter: FlowFilter, hidden: HiddenApps
  ) -> [FlowColumns] {
    rows.filter { !hidden.hides($0) && filter.matches($0) }
  }
}

/// The programs the person hid from the Activity page in this session. Only held in memory.
public struct HiddenApps: Equatable, Sendable {
  public private(set) var programs: Set<String> = []

  public init() {}

  public mutating func hide(_ row: FlowColumns) { programs.insert(row.program) }

  public mutating func showAll() { programs = [] }

  public func hides(_ row: FlowColumns) -> Bool { programs.contains(row.program) }
}
