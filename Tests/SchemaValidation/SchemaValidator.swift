import Foundation

/// A parsed JSON value. Numbers are integers only: the Control API has no floating point.
package enum JSON: Codable, Hashable {
  case null
  case bool(Bool)
  case integer(Int)
  case string(String)
  case array([JSON])
  case object([String: JSON])

  package init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    // Bool first, so `true` never reads as 1.
    if container.decodeNil() {
      self = .null
    } else if let value = try? container.decode(Bool.self) {
      self = .bool(value)
    } else if let value = try? container.decode(Int.self) {
      self = .integer(value)
    } else if let value = try? container.decode(String.self) {
      self = .string(value)
    } else if let value = try? container.decode([JSON].self) {
      self = .array(value)
    } else {
      self = .object(try container.decode([String: JSON].self))
    }
  }

  package init(_ data: Data) throws {
    self = try JSONDecoder().decode(JSON.self, from: data)
  }

  package func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    switch self {
    case .null: try container.encodeNil()
    case .bool(let value): try container.encode(value)
    case .integer(let value): try container.encode(value)
    case .string(let value): try container.encode(value)
    case .array(let value): try container.encode(value)
    case .object(let value): try container.encode(value)
    }
  }

  package var data: Data {
    get throws { try JSONEncoder().encode(self) }
  }
}

/// One step from a JSON value into a member or element.
package enum PathStep: Hashable, CustomStringConvertible {
  case key(String)
  case index(Int)

  package var description: String {
    switch self {
    case .key(let key): "/\(key)"
    case .index(let index): "/\(index)"
    }
  }
}

package struct SchemaViolation: Error, CustomStringConvertible {
  package let description: String

  package init(description: String) {
    self.description = description
  }
}

/// What validating one instance found.
package struct Validation {
  /// The alternatives the instance took (see `SchemaValidator.alternatives`).
  package var taken: Set<String> = []
  /// Where in the instance a value was checked against `enum` or `const`: the places a newer
  /// service could send a value this version does not know.
  package var enumPositions: Set<[PathStep]> = []
  /// Where in the instance a value was checked against an `anyOf` that ends in a fallback for
  /// values this version does not know: any string, or anything at all.
  package var openPositions: Set<[PathStep]> = []
  /// The keys an object that refuses unknown keys may leave out, each as the path to its value
  /// whether the instance has the key or not.
  package var optionalClosedKeys: Set<[PathStep]> = []

  package mutating func formUnion(_ other: Validation) {
    taken.formUnion(other.taken)
    enumPositions.formUnion(other.enumPositions)
    openPositions.formUnion(other.openPositions)
    optionalClosedKeys.formUnion(other.optionalClosedKeys)
  }
}

/// A JSON Schema validator for exactly the keywords the Control API schema uses. It rejects any
/// other keyword, so the schema cannot rely on one that is silently not checked here.
package struct SchemaValidator {
  private static let keywords: Set<String> = [
    "$schema", "$defs", "$ref", "description", "type", "properties", "required",
    "additionalProperties", "items", "maxItems", "maxLength", "minimum", "maximum", "enum", "const",
    "oneOf", "anyOf", "format", "pattern",
  ]

  private let root: [String: JSON]

  /// Every `oneOf` and `anyOf` branch and declared property in the schema, as
  /// `<schema path>/oneOf/<index>` and `<schema path>/properties/<name>`, so tests can check
  /// samples reach all of them.
  package let alternatives: Set<String>

  package init(schema: JSON) throws {
    guard case .object(let root) = schema else { throw SchemaViolation(description: "Root") }
    self.root = root
    var alternatives: Set<String> = []
    try Self.walk(schema, at: "#", root: root, alternatives: &alternatives)
    self.alternatives = alternatives
  }

  /// Validates `instance` against the whole schema.
  @discardableResult
  package func validate(_ instance: JSON) throws -> Validation {
    try check(instance, against: .object(root), at: "#", in: [])
  }

  /// Checks every keyword is supported and every reference resolves, and collects the
  /// alternatives.
  private static func walk(
    _ schema: JSON, at path: String, root: [String: JSON], alternatives: inout Set<String>
  ) throws {
    guard case .object(let keywords) = schema else {
      throw SchemaViolation(description: "\(path): a schema must be an object")
    }
    for (keyword, value) in keywords {
      guard Self.keywords.contains(keyword) else {
        throw SchemaViolation(description: "\(path): unsupported keyword \(keyword)")
      }
      switch (keyword, value) {
      case ("$defs", .object(let defs)), ("properties", .object(let defs)):
        for (name, sub) in defs {
          if keyword == "properties" { alternatives.insert("\(path)/properties/\(name)") }
          try walk(sub, at: "\(path)/\(keyword)/\(name)", root: root, alternatives: &alternatives)
        }
      case ("items", _):
        try walk(value, at: "\(path)/items", root: root, alternatives: &alternatives)
      case ("oneOf", .array(let subs)), ("anyOf", .array(let subs)):
        for (index, sub) in subs.enumerated() {
          alternatives.insert("\(path)/\(keyword)/\(index)")
          try walk(sub, at: "\(path)/\(keyword)/\(index)", root: root, alternatives: &alternatives)
        }
      case ("$ref", .string(let reference)):
        _ = try resolve(reference, in: root)
      case ("additionalProperties", let value) where value != .bool(false):
        throw SchemaViolation(description: "\(path): additionalProperties must be false")
      default:
        break
      }
    }
  }

  private static func resolve(_ reference: String, in root: [String: JSON]) throws -> JSON {
    let prefix = "#/$defs/"
    guard reference.hasPrefix(prefix), case .object(let defs)? = root["$defs"],
      let target = defs[String(reference.dropFirst(prefix.count))]
    else { throw SchemaViolation(description: "Unresolved reference \(reference)") }
    return target
  }

  private func check(
    _ instance: JSON, against schema: JSON, at path: String, in position: [PathStep]
  ) throws -> Validation {
    guard case .object(let keywords) = schema else { return Validation() }
    var result = Validation()
    func fail(_ message: String) -> SchemaViolation {
      SchemaViolation(
        description:
          "\(path) at \(position.map(\.description).joined()): \(message), got \(instance)"
      )
    }

    if case .string(let reference)? = keywords["$ref"] {
      result.formUnion(
        try check(instance, against: Self.resolve(reference, in: root), at: reference, in: position)
      )
    }
    if case .string(let type)? = keywords["type"] {
      switch (type, instance) {
      case ("object", .object), ("array", .array), ("string", .string), ("integer", .integer),
        ("boolean", .bool):
        break
      default: throw fail("expected \(type)")
      }
    }
    if let constant = keywords["const"] {
      guard instance == constant else { throw fail("expected \(constant)") }
      result.enumPositions.insert(position)
    }
    if case .array(let allowed)? = keywords["enum"] {
      guard allowed.contains(instance) else { throw fail("expected one of \(allowed)") }
      result.enumPositions.insert(position)
    }
    if case .string(let format)? = keywords["format"], case .string(let text) = instance {
      switch format {
      case "uuid": guard UUID(uuidString: text) != nil else { throw fail("expected a UUID") }
      case "date-time":
        guard (try? Date(text, strategy: .iso8601)) != nil else { throw fail("expected a date") }
      default: throw fail("unsupported format \(format)")
      }
    }
    if case .object(let members) = instance {
      let properties: [String: JSON]
      if case .object(let declared)? = keywords["properties"] {
        properties = declared
      } else {
        properties = [:]
      }
      var required: Set<String> = []
      if case .array(let names)? = keywords["required"] {
        for case .string(let name) in names {
          guard members[name] != nil else { throw fail("missing required \(name)") }
          required.insert(name)
        }
      }
      if keywords["additionalProperties"] == .bool(false) {
        for name in properties.keys where !required.contains(name) {
          result.optionalClosedKeys.insert(position + [.key(name)])
        }
      }
      for (name, value) in members {
        if let sub = properties[name] {
          result.formUnion(
            try check(
              value, against: sub, at: "\(path)/properties/\(name)", in: position + [.key(name)]))
          result.taken.insert("\(path)/properties/\(name)")
        } else if keywords["additionalProperties"] == .bool(false) {
          throw fail("unexpected property \(name)")
        }
      }
    }
    // Swift's `$` matches only at the end, as ECMA-262's does without the multiline flag;
    // NSRegularExpression's would also match before a final newline.
    if case .string(let text) = instance, case .string(let pattern)? = keywords["pattern"] {
      guard let regex = try? Regex(pattern) else { throw fail("unusable pattern \(pattern)") }
      guard (try? regex.firstMatch(in: text)) != nil else { throw fail("expected \(pattern)") }
    }
    // JSON Schema counts a string's length in Unicode scalars.
    if case .string(let text) = instance, case .integer(let maximum)? = keywords["maxLength"] {
      guard text.unicodeScalars.count <= maximum else {
        throw fail("expected at most \(maximum) characters")
      }
    }
    if case .integer(let number) = instance {
      if case .integer(let minimum)? = keywords["minimum"], number < minimum {
        throw fail("expected at least \(minimum)")
      }
      if case .integer(let maximum)? = keywords["maximum"], number > maximum {
        throw fail("expected at most \(maximum)")
      }
    }
    if case .array(let elements) = instance, case .integer(let maximum)? = keywords["maxItems"] {
      guard elements.count <= maximum else { throw fail("expected at most \(maximum) elements") }
    }
    if case .array(let elements) = instance, let items = keywords["items"] {
      for (index, element) in elements.enumerated() {
        result.formUnion(
          try check(element, against: items, at: "\(path)/items", in: position + [.index(index)]))
      }
    }
    for keyword in ["oneOf", "anyOf"] {
      guard case .array(let subs)? = keywords[keyword] else { continue }
      var matches: [(branch: String, result: Validation)] = []
      for (index, sub) in subs.enumerated() {
        let branch = "\(path)/\(keyword)/\(index)"
        if let branchResult = try? check(instance, against: sub, at: branch, in: position) {
          matches.append((branch, branchResult))
        }
      }
      if keyword == "oneOf" {
        guard matches.count == 1 else {
          throw fail("expected exactly one oneOf branch to match, \(matches.count) did")
        }
      } else {
        guard !matches.isEmpty else { throw fail("expected an anyOf branch to match") }
        let fallbacks: [JSON] = [.object([:]), .object(["type": .string("string")])]
        if subs.contains(where: fallbacks.contains) { result.openPositions.insert(position) }
      }
      for match in matches {
        result.formUnion(match.result)
        result.taken.insert(match.branch)
      }
    }
    return result
  }
}
