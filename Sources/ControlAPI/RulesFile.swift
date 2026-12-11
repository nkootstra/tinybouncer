import Foundation
import TinyBouncerCore

/// A `.tinybouncer-rules` file: rule definitions to share and import, without anything the service
/// keeps about a rule.
///
/// ```json
/// {"$schema": "…", "format": "tinybouncer-rules", "formatVersion": 1,
///  "rules": [{"definition": {…}, "notes": "…", "enabled": true, "lifetime": "forever"}]}
/// ```
///
/// Only `definition` is required in an entry; `notes` defaults to empty, `enabled` to true and
/// `lifetime` to `forever`. A file never holds an id, origin, author, date, revision, profile or
/// approval, which the importing service decides.
///
/// The format is closed at every level. A key or value this version does not know, another
/// `format` or another `formatVersion` refuses the whole file, never one rule: skipping a deny rule
/// would let its traffic through. Every addition to the format raises `formatVersion`.
public struct RulesFile: Hashable, Sendable {
  /// The value of `format`, which says what the JSON is.
  public static let format = "tinybouncer-rules"
  /// The one version this release reads and writes.
  public static let formatVersion = 1
  /// The most rules a file may hold.
  public static let maximumRules = 10_000
  /// The `$schema` written into every file, so editors can check it as it is typed.
  public static let schemaURL =
    "https://raw.githubusercontent.com/nkootstra/tinybouncer/main/Schemas/"
    + "tinybouncer-rules.schema.json"

  public var rules: [Entry]

  public init(rules: [Entry]) {
    self.rules = rules
  }

  /// One rule in a file.
  public struct Entry: Hashable, Sendable {
    public var definition: RuleDefinition
    public var notes: String
    /// Whether the rule takes part in decisions once imported.
    public var enabled: Bool
    public var lifetime: Lifetime

    public init(
      definition: RuleDefinition, notes: String = "", enabled: Bool = true,
      lifetime: Lifetime = .forever
    ) {
      self.definition = definition
      self.notes = notes
      self.enabled = enabled
      self.lifetime = lifetime
    }
  }

  /// How long an imported rule lasts. A file holds no lifetime tied to an app or a login: it
  /// cannot know which run of an app or which session it would end with.
  ///
  /// In JSON: `"forever"` or `{"until": "2027-01-01T00:00:00Z"}`, whole seconds in UTC.
  public enum Lifetime: Hashable, Sendable {
    case forever
    case until(Date)
  }

  /// Reads a file, refusing all of it at the first thing this version does not accept.
  public init(decoding data: Data) throws(RulesFileError) {
    do {
      self = try JSONDecoder().decode(RulesFile.self, from: data)
    } catch let error as RulesFileError {
      throw error
    } catch let error as DecodingError {
      throw RulesFileError(error)
    } catch {
      throw RulesFileError(kind: .notJSON, path: "", reason: "Not valid JSON")
    }
  }

  /// The file as it is written: every key spelled out, sorted, two-space indented, with a trailing
  /// newline, so the same rules always give the same bytes.
  public func encoded() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(self) + Data("\n".utf8)
  }
}

extension RulesExport {
  /// `rules` as `exportRules` answers with them: every rule a file can hold, in the order of
  /// their entries' JSON, and the ids of the others in the order given; `builtInCount` built-in
  /// rules are not in `rules` and are only counted.
  package init(exporting rules: [Rule], builtInCount: Int = 0) {
    var entries: [(json: Data, entry: RulesFile.Entry)] = []
    var leftOut: [UUID] = []
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    for rule in rules {
      guard let entry = RulesFile.Entry(exporting: rule),
        let json = try? encoder.encode(entry)
      else {
        leftOut.append(rule.id)
        continue
      }
      entries.append((json, entry))
    }
    entries.sort { $0.json.lexicographicallyPrecedes($1.json) }
    self.init(
      file: RulesFile(rules: entries.map(\.entry)), leftOut: leftOut, builtInCount: builtInCount)
  }
}

extension RulesFile.Entry {
  /// `rule` as a file holds it, or nil when a file cannot: a rule of one profile, or one that
  /// lasts until an app quits or the user logs out.
  package init?(exporting rule: Rule) {
    guard rule.profile == nil else { return nil }
    let lifetime: RulesFile.Lifetime
    switch rule.lifetime {
    case .forever: lifetime = .forever
    case .until(let date): lifetime = .until(date)
    case .untilQuit, .untilLogout: return nil
    }
    self.init(
      definition: rule.definition, notes: rule.notes, enabled: rule.enabled, lifetime: lifetime)
  }
}

/// Why a rules file was refused, and where in it.
///
/// `path` and `reason` can quote the file, so escape them before they reach a terminal.
public struct RulesFileError: Error, Hashable, Sendable, CustomStringConvertible {
  public enum Kind: Hashable, Sendable {
    /// The bytes are not JSON.
    case notJSON
    /// Not a rules file, or one in a format version this release does not read.
    case unsupportedFormat
    /// A key this version does not know, which a newer format version may have added.
    case unknownKey
    /// A key that must be there is not.
    case missingKey
    /// A value of the wrong type, or one this version does not accept.
    case invalidValue
    /// More than `RulesFile.maximumRules` rules.
    case tooManyRules
  }

  public let kind: Kind
  /// Where the problem is, such as `rules[3].definition.remote`; empty for the file as a whole.
  public let path: String
  /// What is wrong there, for a person.
  public let reason: String

  public var description: String { path.isEmpty ? reason : "\(path): \(reason)" }

  init(kind: Kind, path: String, reason: String) {
    self.kind = kind
    self.path = path
    self.reason = reason
  }

  init(kind: Kind, at codingPath: [any CodingKey], reason: String) {
    let path = codingPath.map { key in
      key.intValue.map { "[\($0)]" } ?? ".\(key.stringValue)"
    }.joined()
    self.init(
      kind: kind, path: path.hasPrefix(".") ? String(path.dropFirst()) : path, reason: reason)
  }

  init(_ error: DecodingError) {
    switch error {
    case .keyNotFound(let key, let context):
      self.init(kind: .missingKey, at: context.codingPath + [key], reason: "Missing")
    case .typeMismatch(_, let context), .valueNotFound(_, let context):
      self.init(kind: .invalidValue, at: context.codingPath, reason: "Wrong type of value")
    case .dataCorrupted(let context) where context.underlyingError is UnknownKey:
      self.init(kind: .unknownKey, at: context.codingPath, reason: "Unknown key")
    case .dataCorrupted(let context) where context.underlyingError is CodeID.Refusal:
      // The decoder's message quotes the code ID; the forms are what a person needs.
      self.init(
        kind: .invalidValue, at: context.codingPath,
        reason: "\(CodeID.Refusal())")
    case .dataCorrupted(let context) where context.codingPath.isEmpty:
      self.init(kind: .notJSON, path: "", reason: "Not valid JSON")
    case .dataCorrupted(let context):
      self.init(kind: .invalidValue, at: context.codingPath, reason: context.debugDescription)
    @unknown default:
      self.init(kind: .invalidValue, path: "", reason: "Unreadable")
    }
  }
}

extension RulesFile: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case schema = "$schema"
    case format, formatVersion, rules
  }

  /// Reads `format` and `formatVersion` before anything else: a newer file may hold keys this
  /// version does not know, and is better refused for its version.
  public init(from decoder: any Decoder) throws {
    let values = try decoder.container(keyedBy: CodingKeys.self)
    let format = try values.decode(String.self, forKey: .format)
    guard format == Self.format else {
      throw RulesFileError(
        kind: .unsupportedFormat, path: "format",
        reason: "Not a Tiny Bouncer rules file, whose format is \(Self.format)")
    }
    let version = try values.decode(Int.self, forKey: .formatVersion)
    guard version == Self.formatVersion else {
      throw RulesFileError(
        kind: .unsupportedFormat, path: "formatVersion",
        reason: "Format version \(version); this release reads version \(Self.formatVersion)")
    }
    try decoder.refuseKeys(except: CodingKeys.allCases)
    _ = try values.decodeUnlessAbsent(String.self, forKey: .schema)
    var list = try values.nestedUnkeyedContainer(forKey: .rules)
    // Counted before any rule is read, so an oversized file costs nothing to refuse.
    if let count = list.count, count > Self.maximumRules {
      throw RulesFileError(
        kind: .tooManyRules, path: "rules",
        reason: "\(count) rules; a file holds at most \(Self.maximumRules)")
    }
    var rules: [Entry] = []
    while !list.isAtEnd {
      rules.append(try list.decode(Entry.self))
    }
    self.rules = rules
  }

  public func encode(to encoder: any Encoder) throws {
    var values = encoder.container(keyedBy: CodingKeys.self)
    try values.encode(Self.schemaURL, forKey: .schema)
    try values.encode(Self.format, forKey: .format)
    try values.encode(Self.formatVersion, forKey: .formatVersion)
    try values.encode(rules, forKey: .rules)
  }
}

extension RulesFile.Entry: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case definition, notes, enabled, lifetime
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let values = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      definition: try values.decode(RuleDefinition.self, forKey: .definition),
      notes: try values.decodeUnlessAbsent(String.self, forKey: .notes) ?? "",
      enabled: try values.decodeUnlessAbsent(Bool.self, forKey: .enabled) ?? true,
      lifetime: try values.decodeUnlessAbsent(RulesFile.Lifetime.self, forKey: .lifetime)
        ?? .forever)
  }

  public func encode(to encoder: any Encoder) throws {
    var values = encoder.container(keyedBy: CodingKeys.self)
    try values.encode(definition, forKey: .definition)
    try values.encode(notes, forKey: .notes)
    try values.encode(enabled, forKey: .enabled)
    try values.encode(lifetime, forKey: .lifetime)
  }
}

extension RulesFile.Lifetime {
  /// The lifetime of a rule made from an entry.
  public var ruleLifetime: RuleLifetime {
    switch self {
    case .forever: .forever
    case .until(let date): .until(date)
    }
  }
}

extension RulesFile.Lifetime: Codable {
  /// Read as a rule's lifetime, which is as strict, and refused unless it is one a file may hold.
  public init(from decoder: any Decoder) throws {
    switch try RuleLifetime(from: decoder) {
    case .forever: self = .forever
    case .until(let date): self = .until(date)
    case .untilQuit, .untilLogout:
      throw DecodingError.dataCorrupted(
        .init(
          codingPath: decoder.codingPath,
          debugDescription: "A rules file holds only forever and until lifetimes"))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .forever: try RuleLifetime.forever.encode(to: encoder)
    case .until(let date): try RuleLifetime.until(date).encode(to: encoder)
    }
  }
}
