import Foundation

/// Whether connections are being filtered.
///
/// On the wire: `"running"`, `"off"` or `{"pausedUntil": "2027-01-01T00:00:00Z"}`, the date in ISO
/// 8601 UTC with second precision.
public enum FilterState: Hashable, Sendable {
  case running
  /// Every connection is allowed until the date, then filtering resumes by itself.
  case paused(until: Date)
  /// Every connection is allowed.
  case off
}

extension FilterState {
  /// The state as it stands at `now`: a pause whose end has come is running again.
  public func asOf(_ now: Date) -> FilterState {
    if case .paused(let until) = self, until <= now { return .running }
    return self
  }
}

extension FilterState: Codable {
  private enum CodingKeys: String, CodingKey {
    case pausedUntil
  }

  public init(from decoder: any Decoder) throws {
    if let word = try? decoder.singleValueContainer().decode(String.self) {
      switch word {
      case "running": self = .running
      case "off": self = .off
      default:
        throw DecodingError.dataCorrupted(
          .init(codingPath: decoder.codingPath, debugDescription: "Unknown: \(word)"))
      }
      return
    }
    try decoder.refuseKeys(except: [CodingKeys.pausedUntil])
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let text = try container.decode(String.self, forKey: .pausedUntil)
    guard let date = try? Date(text, strategy: .iso8601) else {
      throw DecodingError.dataCorruptedError(
        forKey: .pausedUntil, in: container, debugDescription: "Not an ISO 8601 date: \(text)")
    }
    self = .paused(until: date)
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .running, .off:
      var container = encoder.singleValueContainer()
      try container.encode(self == .running ? "running" : "off")
    case .paused(let date):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(date.formatted(.iso8601), forKey: .pausedUntil)
    }
  }
}
