import Foundation

/// The recent flows and counters as the system extension sends them to the app: JSON with a
/// version, so an app and an extension from different builds can tell they do not match.
public struct FlowSnapshot: Hashable, Sendable, Codable {
  /// Raise it whenever a change to the records or counters would decode wrongly in the other.
  public static let currentVersion = 2
  /// The largest encoded snapshot either side accepts. A full one of the longest strings, each
  /// escaped at its worst, is below it.
  public static let maximumEncodedSize = 4 << 20
  /// The most records a snapshot may hold.
  public static let maximumRecords = 1000

  public var version: Int
  /// Newest first.
  public var records: [FlowRecord]
  public var counters: FlowCounters

  public init(records: [FlowRecord], counters: FlowCounters) {
    version = Self.currentVersion
    self.records = records
    self.counters = counters
  }

  public func encoded() throws -> Data {
    try JSONEncoder().encode(self)
  }

  /// The snapshot in `data`, refused unless it is small enough, of `currentVersion` and whole.
  public static func decoded(from data: Data) throws(FlowSnapshotError) -> FlowSnapshot {
    guard data.count <= maximumEncodedSize else { throw .tooLarge(data.count) }
    let decoder = JSONDecoder()
    struct Header: Decodable { var version: Int }
    guard let header = try? decoder.decode(Header.self, from: data) else { throw .unreadable }
    guard header.version == currentVersion else { throw .otherVersion(header.version) }
    guard let snapshot = try? decoder.decode(FlowSnapshot.self, from: data) else {
      throw .unreadable
    }
    guard snapshot.records.count <= maximumRecords else { throw .unreadable }
    return snapshot
  }
}

/// Why a snapshot could not be read.
public enum FlowSnapshotError: Error, Hashable, Sendable {
  case tooLarge(Int)
  /// Made by a build with another `FlowSnapshot.currentVersion`.
  case otherVersion(Int)
  case unreadable
}
