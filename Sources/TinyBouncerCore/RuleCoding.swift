import Foundation

/// A value written either as a bare word (`"any"`) or as an object with one key
/// (`{"domain": "example.com"}`), the shape every multi-form rule criterion uses.
enum WordOrTagged<Key: CodingKey & CaseIterable> {
  case word(String)
  case tagged(Key, KeyedDecodingContainer<Key>)

  init(from decoder: any Decoder) throws {
    if let word = try? decoder.singleValueContainer().decode(String.self) {
      self = .word(word)
      return
    }
    // A typed container lists only the keys it knows, so an extra key would go unseen.
    try decoder.refuseKeys(except: Array(Key.allCases))
    let container = try decoder.container(keyedBy: Key.self)
    guard container.allKeys.count == 1, let key = container.allKeys.first else {
      throw DecodingError.dataCorrupted(
        .init(codingPath: decoder.codingPath, debugDescription: "Expected exactly one key"))
    }
    self = .tagged(key, container)
  }
}

extension DecodingError {
  static func unknownWord(_ word: String, in decoder: any Decoder) -> DecodingError {
    .dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unknown: \(word)"))
  }
}

/// Stores a date as an ISO 8601 UTC string with second precision, whatever the encoder's
/// date strategy, so the JSON does not depend on who writes it. The date is cut to whole
/// seconds when stored, so a value equals itself after a save and load.
package struct WholeSecondDate: Hashable, Sendable, Codable {
  package let date: Date

  package init(_ date: Date) {
    self.date = date.wholeSeconds
  }

  package init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    let text = try container.decode(String.self)
    guard let date = Date(iso8601Text: text) else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "Not an ISO 8601 date: \(text)")
    }
    self.date = date
  }

  package func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(date.iso8601Text)
  }
}

extension Date {
  /// Accepts fractional seconds too, for hand-edited files, and drops them.
  package init?(iso8601Text text: String) {
    let fractional = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    guard let date = (try? Date(text, strategy: .iso8601)) ?? (try? fractional.parse(text)) else {
      return nil
    }
    self = date.wholeSeconds
  }

  /// Rounded down, as the ISO 8601 format writes it.
  package var wholeSeconds: Date {
    Date(timeIntervalSinceReferenceDate: timeIntervalSinceReferenceDate.rounded(.down))
  }

  package var iso8601Text: String { formatted(.iso8601) }
}
