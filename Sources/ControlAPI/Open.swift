import Foundation

/// A value in an answer from the service that a newer service may extend: a firewall mode, filter
/// state or extension health, or the role an error names.
///
/// Decoding never fails on it. A value this version does not know, or a known kind of value it
/// cannot read, is kept as it came, as `unknown`, and encodes back unchanged. The enum itself stays
/// closed, so code that acts on a value has to decide what to do with one it does not know.
public enum Open<Known: Codable & Hashable & Sendable>: Hashable, Sendable {
  case known(Known)
  case unknown(JSONValue)
}

extension Open: Codable {
  public init(from decoder: any Decoder) throws {
    if let known = try? Known(from: decoder) {
      self = .known(known)
    } else {
      self = .unknown(try JSONValue(from: decoder))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .known(let value): try value.encode(to: encoder)
    case .unknown(let value): try value.encode(to: encoder)
    }
  }
}

/// Any JSON value, kept as it was read so that it can be shown and written back unchanged.
public enum JSONValue: Hashable, Sendable {
  case null
  case bool(Bool)
  case integer(Int)
  case number(Double)
  case string(String)
  case array([JSONValue])
  case object([String: JSONValue])
}

extension JSONValue: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    // Bool before the numbers, so `true` never reads as 1.
    if container.decodeNil() {
      self = .null
    } else if let value = try? container.decode(Bool.self) {
      self = .bool(value)
    } else if let value = try? container.decode(Int.self) {
      self = .integer(value)
    } else if let value = try? container.decode(Double.self) {
      self = .number(value)
    } else if let value = try? container.decode(String.self) {
      self = .string(value)
    } else if let value = try? container.decode([JSONValue].self) {
      self = .array(value)
    } else {
      self = .object(try container.decode([String: JSONValue].self))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    switch self {
    case .null: try container.encodeNil()
    case .bool(let value): try container.encode(value)
    case .integer(let value): try container.encode(value)
    case .number(let value): try container.encode(value)
    case .string(let value): try container.encode(value)
    case .array(let value): try container.encode(value)
    case .object(let value): try container.encode(value)
    }
  }
}

extension JSONValue: CustomStringConvertible {
  /// Compact JSON with sorted keys. Raw: whoever wrote the value chose it, so escape it before it
  /// reaches a terminal or an agent.
  public var description: String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    guard let data = try? encoder.encode(self) else { return "?" }
    return String(decoding: data, as: UTF8.self)
  }
}
