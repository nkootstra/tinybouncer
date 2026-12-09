/// Any key of a JSON object, so decoding can see keys a type does not define.
private struct AnyKey: CodingKey {
  let stringValue: String
  let intValue: Int? = nil

  init(stringValue: String) {
    self.stringValue = stringValue
  }

  init?(intValue: Int) {
    nil
  }
}

extension KeyedDecodingContainer {
  /// Nil only when the key is absent. `decodeIfPresent` reads an explicit `null` as absent, so a
  /// strict object would accept a value its schema refuses.
  package func decodeUnlessAbsent<Value: Decodable>(_ type: Value.Type, forKey key: Key) throws
    -> Value?
  {
    contains(key) ? try decode(type, forKey: key) : nil
  }
}

/// The underlying error of the `DecodingError` that `refuseKeys(except:)` throws, so a reader can
/// tell an unknown key from a bad value.
package struct UnknownKey: Error {}

extension Decoder {
  /// Throws when the object being decoded has a key outside `allowed`. Synthesized decoding drops
  /// unknown keys, which would let a caller send fields the service silently ignores.
  package func refuseKeys<Key: CodingKey>(except allowed: [Key]) throws {
    let names = Set(allowed.map(\.stringValue))
    let container = try container(keyedBy: AnyKey.self)
    if let unknown = container.allKeys.first(where: { !names.contains($0.stringValue) }) {
      throw DecodingError.dataCorrupted(
        .init(
          codingPath: codingPath + [unknown], debugDescription: "Unknown field",
          underlyingError: UnknownKey()))
    }
  }
}
