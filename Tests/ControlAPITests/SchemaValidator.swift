import Foundation

/// A parsed JSON value. Numbers are integers only: the Control API has no floating point.
enum JSON: Decodable, Equatable {
  case bool(Bool)
  case integer(Int)
  case string(String)
  case array([JSON])
  case object([String: JSON])

  init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    // Bool first, so `true` never reads as 1.
    if let value = try? container.decode(Bool.self) {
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

  init(_ data: Data) throws {
    self = try JSONDecoder().decode(JSON.self, from: data)
  }
}

struct SchemaViolation: Error, CustomStringConvertible {
  let description: String
}

/// A JSON Schema validator for exactly the keywords the Control API schema uses. It rejects any
/// other keyword, so the schema cannot rely on one that is silently not checked here.
struct SchemaValidator {
  private static let keywords: Set<String> = [
    "$schema", "$defs", "$ref", "description", "type", "properties", "required",
    "additionalProperties", "items", "enum", "const", "oneOf", "format",
  ]

  private let root: [String: JSON]

  /// Every `oneOf` branch and declared property in the schema, as `<schema path>/oneOf/<index>`
  /// and `<schema path>/properties/<name>`, so tests can check samples reach all of them.
  let alternatives: Set<String>

  init(schema: JSON) throws {
    guard case .object(let root) = schema else { throw SchemaViolation(description: "Root") }
    self.root = root
    var alternatives: Set<String> = []
    try Self.walk(schema, at: "#", root: root, alternatives: &alternatives)
    self.alternatives = alternatives
  }

  /// Validates `instance` against the whole schema and returns the alternatives it took.
  func validate(_ instance: JSON) throws -> Set<String> {
    try check(instance, against: .object(root), at: "#")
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
      case ("oneOf", .array(let subs)):
        for (index, sub) in subs.enumerated() {
          alternatives.insert("\(path)/oneOf/\(index)")
          try walk(sub, at: "\(path)/oneOf/\(index)", root: root, alternatives: &alternatives)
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

  private func check(_ instance: JSON, against schema: JSON, at path: String) throws -> Set<String>
  {
    guard case .object(let keywords) = schema else { return [] }
    var taken: Set<String> = []
    func fail(_ message: String) -> SchemaViolation {
      SchemaViolation(description: "\(path): \(message), got \(instance)")
    }

    if case .string(let reference)? = keywords["$ref"] {
      taken.formUnion(
        try check(instance, against: Self.resolve(reference, in: root), at: reference))
    }
    if case .string(let type)? = keywords["type"] {
      switch (type, instance) {
      case ("object", .object), ("array", .array), ("string", .string), ("integer", .integer),
        ("boolean", .bool):
        break
      default: throw fail("expected \(type)")
      }
    }
    if let constant = keywords["const"], instance != constant {
      throw fail("expected \(constant)")
    }
    if case .array(let allowed)? = keywords["enum"], !allowed.contains(instance) {
      throw fail("expected one of \(allowed)")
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
      if case .array(let required)? = keywords["required"] {
        for case .string(let name) in required where members[name] == nil {
          throw fail("missing required \(name)")
        }
      }
      for (name, value) in members {
        if let sub = properties[name] {
          taken.formUnion(try check(value, against: sub, at: "\(path)/properties/\(name)"))
          taken.insert("\(path)/properties/\(name)")
        } else if keywords["additionalProperties"] == .bool(false) {
          throw fail("unexpected property \(name)")
        }
      }
    }
    if case .array(let elements) = instance, let items = keywords["items"] {
      for element in elements {
        taken.formUnion(try check(element, against: items, at: "\(path)/items"))
      }
    }
    if case .array(let subs)? = keywords["oneOf"] {
      var matches: [(index: Int, taken: Set<String>)] = []
      for (index, sub) in subs.enumerated() {
        if let branchTaken = try? check(instance, against: sub, at: "\(path)/oneOf/\(index)") {
          matches.append((index, branchTaken))
        }
      }
      guard matches.count == 1, let match = matches.first else {
        throw fail("expected exactly one oneOf branch to match, \(matches.count) did")
      }
      taken.formUnion(match.taken)
      taken.insert("\(path)/oneOf/\(match.index)")
    }
    return taken
  }
}
