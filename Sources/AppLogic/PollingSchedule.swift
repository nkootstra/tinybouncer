/// How long the app waits between reads of the status and the proposals while it runs. The
/// extension has no event stream yet, so the app asks again: every `interval` while it reaches
/// the extension, and, while it does not, twice as long after each failed read, up to `longest`,
/// so a missing extension is not asked in a storm. A copy that can never connect stops asking.
public struct PollingSchedule: Hashable, Sendable {
  public static let interval = Duration.seconds(15)
  public static let longest = Duration.seconds(120)

  /// Reads in a row that did not reach the extension.
  public private(set) var failures = 0

  public init() {}

  /// The wait after a read that left `connection`; nil to stop asking.
  public mutating func next(after connection: ConnectionState) -> Duration? {
    switch connection {
    case .notThisBuild:
      return nil
    case .connected, .checking:
      failures = 0
      return Self.interval
    case .notReached, .refused, .otherRelease:
      failures += 1
      let factor = 1 << min(failures, 4)
      return min(Self.interval * factor, Self.longest)
    }
  }

  /// A person looked, such as by opening the window: the next wait starts from `interval` again.
  public mutating func reset() {
    failures = 0
  }
}
