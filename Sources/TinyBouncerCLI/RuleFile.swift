import ControlAPI
import Foundation
import TinyBouncerCore

/// Reads the JSON a write command takes with `--file`: a new rule for `rules add`, a `set` for
/// `rules update`. Read as strictly as the service reads the request, with the same decoders, so
/// a file this version cannot read fully is refused here rather than sent in part.
enum RuleFile {
  /// The largest file read, in bytes: the service refuses larger requests anyway.
  static let maximumSize = 64 * 1024

  /// The bytes of `path`, or of standard input for `-`.
  static func read(_ path: String, console: Console) throws(ControlError) -> Data {
    let data: Data
    if path == "-" {
      data = console.standardInput()
    } else {
      do {
        data = try Data(contentsOf: URL(filePath: path))
      } catch {
        throw .invalidRequest(reason: "the file \(path) could not be read")
      }
    }
    guard data.count <= maximumSize else {
      throw .invalidRequest(reason: "the file is larger than \(maximumSize) bytes")
    }
    return data
  }

  /// The rule an `addRule` request would carry: the keys of `addRule` without `call`, `rationale`
  /// and `dryRun`, which the command takes as `--why` and `--dry-run`. Decoded as that request,
  /// so the file means exactly what the service would read.
  static func newRule(from data: Data) throws(ControlError) -> NewRule {
    var object = try self.object(in: data)
    for (key, flag) in [("rationale", "--why"), ("dryRun", "--dry-run")]
    where object[key] != nil {
      throw .invalidRequest(reason: "the file sets \(key): give it with \(flag) instead")
    }
    guard object["call"] == nil else {
      throw .invalidRequest(reason: "the file names a call: it holds only the rule")
    }
    object["call"] = .string(ControlCall.addRule.rawValue)
    let request: ControlRequest = try decode(JSONValue.object(object))
    guard case .addRule(let rule, _, _) = request else {
      throw .invalidRequest(reason: "the file does not hold a rule")
    }
    return rule
  }

  /// The `set` of an `updateRule` request.
  static func update(from data: Data) throws(ControlError) -> RuleUpdate {
    try decode(JSONValue.object(try object(in: data)))
  }

  static func setTwice(_ key: String, flag: String) -> ControlError {
    .invalidRequest(reason: "the file and \(flag) both set \(key): set it once")
  }

  private static func object(in data: Data) throws(ControlError) -> [String: JSONValue] {
    guard let value = try? JSONDecoder().decode(JSONValue.self, from: data) else {
      throw .invalidRequest(reason: "the file is not JSON")
    }
    guard case .object(let object) = value else {
      throw .invalidRequest(reason: "the file must hold one JSON object")
    }
    return object
  }

  /// Decodes `value` as `Value`, with a reason that names the place in the file and not the
  /// decoder's message, which differs by platform and can quote the file.
  private static func decode<Value: Decodable>(_ value: JSONValue) throws(ControlError) -> Value {
    do {
      return try JSONDecoder().decode(Value.self, from: JSONEncoder().encode(value))
    } catch let error as DecodingError {
      throw .invalidRequest(reason: reason(for: error))
    } catch {
      throw .invalidRequest(reason: "the file could not be read as a rule")
    }
  }

  private static func reason(for error: DecodingError) -> String {
    switch error {
    case .keyNotFound(let key, let context):
      "the file lacks \(place(context.codingPath + [key]))"
    case .typeMismatch(_, let context), .valueNotFound(_, let context):
      "the file has a value of the wrong type at \(place(context.codingPath))"
    case .dataCorrupted(let context) where context.underlyingError is UnknownKey:
      "the file has a key this version does not know: \(place(context.codingPath))"
    case .dataCorrupted(let context) where context.underlyingError is CodeID.Refusal:
      "the file has no code ID in a known form at \(place(context.codingPath)): write "
        + CodeID.forms
    case .dataCorrupted(let context):
      "the file has a value this version does not accept at \(place(context.codingPath))"
    @unknown default:
      "the file could not be read as a rule"
    }
  }

  /// Where in the file, such as `definition.ports[0]`, or `the top level`.
  private static func place(_ path: [any CodingKey]) -> String {
    let place = path.map { key in key.intValue.map { "[\($0)]" } ?? ".\(key.stringValue)" }
      .joined()
    guard !place.isEmpty else { return "the top level" }
    return place.hasPrefix(".") ? String(place.dropFirst()) : place
  }
}
