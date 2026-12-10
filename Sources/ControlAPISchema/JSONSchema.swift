import Foundation

/// A JSON Schema (draft 2020-12) built from the few keywords the Control API needs.
struct JSONSchema: Sendable {
  private var keywords: [String: CanonicalJSON]

  private init(_ keywords: [String: CanonicalJSON]) {
    self.keywords = keywords
  }

  static let string = JSONSchema(["type": "string"])
  static let integer = JSONSchema(["type": "integer"])
  static let boolean = JSONSchema(["type": "boolean"])
  static let uuid = JSONSchema(["type": "string", "format": "uuid"])
  /// ISO 8601 in UTC with second precision.
  static let dateTime = JSONSchema(["type": "string", "format": "date-time"])

  /// Any value at all: the last branch of a union a newer service may extend with new forms.
  static let anything = JSONSchema([:])

  /// An object with exactly these properties, of which `required` must be present: what flows
  /// toward the service, and rule definitions in both directions.
  static func closedObject(_ properties: [String: JSONSchema], required: [String] = [])
    -> JSONSchema
  {
    var schema = openObject(properties, required: required)
    schema.keywords["additionalProperties"] = false
    return schema
  }

  /// An object with these properties, of which `required` must be present, and any others, which
  /// a client ignores: what flows from the service, so a newer service can add fields.
  static func openObject(_ properties: [String: JSONSchema], required: [String] = [])
    -> JSONSchema
  {
    var keywords: [String: CanonicalJSON] = [
      "type": "object",
      "properties": .object(properties.mapValues(\.json)),
    ]
    if !required.isEmpty {
      keywords["required"] = .array(required.map(CanonicalJSON.string))
    }
    return JSONSchema(keywords)
  }

  static func array(of items: JSONSchema) -> JSONSchema {
    JSONSchema(["type": "array", "items": items.json])
  }

  static func array(of items: JSONSchema, atMost maximum: Int) -> JSONSchema {
    var schema = array(of: items)
    schema.keywords["maxItems"] = .integer(maximum)
    return schema
  }

  /// A string of at most `maximum` Unicode scalars, which JSON Schema calls characters.
  static func string(atMost maximum: Int) -> JSONSchema {
    var schema = string
    schema.keywords["maxLength"] = .integer(maximum)
    return schema
  }

  /// A string the ECMA-262 regular expression `pattern` matches. JSON Schema does not anchor a
  /// pattern, so `pattern` carries its own `^` and `$`.
  static func string(matching pattern: String) -> JSONSchema {
    var schema = string
    schema.keywords["pattern"] = .string(pattern)
    return schema
  }

  /// An integer from `minimum` to `maximum`, both included.
  static func integer(from minimum: Int, to maximum: Int) -> JSONSchema {
    var schema = integer
    schema.keywords["minimum"] = .integer(minimum)
    schema.keywords["maximum"] = .integer(maximum)
    return schema
  }

  static func constant(_ value: String) -> JSONSchema {
    JSONSchema(["const": .string(value)])
  }

  static func constant(_ value: Int) -> JSONSchema {
    JSONSchema(["const": .integer(value)])
  }

  static func enumeration(_ values: [String]) -> JSONSchema {
    JSONSchema(["type": "string", "enum": .array(values.map(CanonicalJSON.string))])
  }

  /// The raw values of a string enum, in declaration order.
  static func enumeration<Value: CaseIterable & RawRepresentable>(of _: Value.Type) -> JSONSchema
  where Value.RawValue == String {
    enumeration(Value.allCases.map(\.rawValue))
  }

  /// Exactly one of `schemas` must match.
  static func oneOf(_ schemas: [JSONSchema]) -> JSONSchema {
    JSONSchema(["oneOf": .array(schemas.map(\.json))])
  }

  /// At least one of `schemas` must match.
  static func anyOf(_ schemas: [JSONSchema]) -> JSONSchema {
    JSONSchema(["anyOf": .array(schemas.map(\.json))])
  }

  /// A value of the enum `type`, or any other string, which a newer service may send and a client
  /// keeps as unknown.
  static func openEnumeration(_ type: any JSONSchemaDescribing.Type) -> JSONSchema {
    anyOf([ref(type), string])
  }

  /// A value of the union `type`, or anything else, which a client keeps as unknown.
  static func openUnion(_ type: any JSONSchemaDescribing.Type) -> JSONSchema {
    anyOf([ref(type), anything])
  }

  /// A reference to the definition of `type` in the document's `$defs`.
  static func ref(_ type: any JSONSchemaDescribing.Type) -> JSONSchema {
    JSONSchema(["$ref": .string("#/$defs/\(type.definitionName)")])
  }

  func described(_ text: String) -> JSONSchema {
    var copy = self
    copy.keywords["description"] = .string(text)
    return copy
  }

  /// This schema as a whole document, with `definitions` under `$defs` for `ref` to point at.
  func document(defining definitions: [any JSONSchemaDescribing.Type]) -> CanonicalJSON {
    var keywords = keywords
    keywords["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    keywords["$defs"] = .object(
      Dictionary(uniqueKeysWithValues: definitions.map { ($0.definitionName, $0.jsonSchema.json) }))
    return .object(keywords)
  }

  /// This schema as a whole document, with the definitions among `candidates` that it refers to,
  /// directly or through another definition, under `$defs`; without `$defs` when it refers to
  /// none. A reference to a type not among `candidates` is left unresolved.
  func document(definingReferencedFrom candidates: [any JSONSchemaDescribing.Type])
    -> CanonicalJSON
  {
    let byName = Dictionary(uniqueKeysWithValues: candidates.map { ($0.definitionName, $0) })
    var defined: [String: CanonicalJSON] = [:]
    var pending = json.references
    while let name = pending.popLast() {
      guard defined[name] == nil, let type = byName[name] else { continue }
      let definition = type.jsonSchema.json
      defined[name] = definition
      pending += definition.references
    }
    var keywords = keywords
    keywords["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    if !defined.isEmpty { keywords["$defs"] = .object(defined) }
    return .object(keywords)
  }

  private var json: CanonicalJSON { .object(keywords) }
}

/// A type with a definition in the Control API schema.
protocol JSONSchemaDescribing {
  /// The key of this type's definition in `$defs`. Spelled out rather than taken from the Swift
  /// type name, so renaming a type cannot change the published schema.
  static var definitionName: String { get }
  static var jsonSchema: JSONSchema { get }
}

/// A JSON value written out the same way on every platform: object keys sorted by their UTF-8
/// bytes, two-space indentation, `/` left unescaped, integers only and a trailing newline.
/// `JSONEncoder` does not promise byte-identical output across Foundation implementations.
enum CanonicalJSON: Sendable, ExpressibleByStringLiteral, ExpressibleByBooleanLiteral {
  case string(String)
  case integer(Int)
  case boolean(Bool)
  case array([CanonicalJSON])
  case object([String: CanonicalJSON])

  init(stringLiteral value: String) {
    self = .string(value)
  }

  init(booleanLiteral value: Bool) {
    self = .boolean(value)
  }

  var serialized: Data {
    var text = ""
    write(to: &text, indent: "")
    text += "\n"
    return Data(text.utf8)
  }

  /// The names of the `$defs` every `$ref` in this value points at.
  var references: [String] {
    switch self {
    case .string, .integer, .boolean: []
    case .array(let elements): elements.flatMap(\.references)
    case .object(let members):
      members.flatMap { key, value -> [String] in
        if key == "$ref", case .string(let target) = value, target.hasPrefix("#/$defs/") {
          [String(target.dropFirst("#/$defs/".count))]
        } else {
          value.references
        }
      }
    }
  }

  private func write(to text: inout String, indent: String) {
    let inner = indent + "  "
    switch self {
    case .string(let value):
      Self.writeString(value, to: &text)
    case .integer(let value):
      text += String(value)
    case .boolean(let value):
      text += value ? "true" : "false"
    case .array(let elements):
      guard !elements.isEmpty else {
        text += "[]"
        return
      }
      text += "[\n"
      for (index, element) in elements.enumerated() {
        text += inner
        element.write(to: &text, indent: inner)
        text += index == elements.count - 1 ? "\n" : ",\n"
      }
      text += indent + "]"
    case .object(let members):
      guard !members.isEmpty else {
        text += "{}"
        return
      }
      let keys = members.keys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
      text += "{\n"
      for (index, key) in keys.enumerated() {
        text += inner
        Self.writeString(key, to: &text)
        text += ": "
        members[key]?.write(to: &text, indent: inner)
        text += index == keys.count - 1 ? "\n" : ",\n"
      }
      text += indent + "}"
    }
  }

  private static func writeString(_ value: String, to text: inout String) {
    text += "\""
    for scalar in value.unicodeScalars {
      switch scalar {
      case "\"": text += "\\\""
      case "\\": text += "\\\\"
      case "\n": text += "\\n"
      case "\r": text += "\\r"
      case "\t": text += "\\t"
      case _ where scalar.value < 0x20:
        let hex = String(scalar.value, radix: 16)
        text += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
      default: text.unicodeScalars.append(scalar)
      }
    }
    text += "\""
  }
}
