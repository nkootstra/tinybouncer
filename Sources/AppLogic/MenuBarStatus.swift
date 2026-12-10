import ControlAPI
import TinyBouncerCore

/// The state at a glance, for the menu-bar item and the header of its popover: a few words and
/// a tone, from the filter configuration the system reports and what the extension last said.
/// It never says filtering unless the system reports the filter on and the extension answers
/// that it runs.
public struct MenuBarStatus: Hashable, Sendable {
  public enum Tone: Hashable, Sendable {
    /// Filtering, as set up.
    case good
    /// Not filtering, or not known to be: the person may want to look.
    case attention
    /// Still finding out.
    case neutral
  }

  /// A few words, such as "Connected and filtering".
  public let words: String
  public let tone: Tone
  /// Whether the item shows the filter as filtering, in full strength.
  public let isFiltering: Bool

  /// - Parameters:
  ///   - filter: The filter configuration as the system last reported it.
  ///   - connection: What the last call to the extension left.
  ///   - status: What the extension last reported; nil when it has not.
  public init(
    filter: SetupProgress.Filter, connection: ConnectionState, status: FirewallStatus?
  ) {
    switch filter {
    case .notInstalled, .off:
      (words, tone, isFiltering) = ("Filter off", .attention, false)
    case .unknown:
      (words, tone, isFiltering) = ("Connecting…", .neutral, false)
    case .on:
      switch connection {
      case .checking:
        (words, tone, isFiltering) = ("Connecting…", .neutral, false)
      case .notThisBuild, .notReached, .refused, .otherRelease:
        (words, tone, isFiltering) = ("Cannot connect", .attention, false)
      case .connected:
        switch status?.filter {
        case .known(.running):
          (words, tone, isFiltering) = ("Connected and filtering", .good, true)
        case .known(.paused):
          (words, tone, isFiltering) = ("Filter paused", .attention, false)
        case .known(.off):
          (words, tone, isFiltering) = ("Filter off", .attention, false)
        case .unknown, nil:
          (words, tone, isFiltering) = ("Connected", .neutral, false)
        }
      }
    }
  }

  /// What VoiceOver reads for the menu-bar item: the app's name, the state and how many
  /// proposals wait.
  public func accessibilityLabel(waiting: Int) -> String {
    let proposals =
      switch waiting {
      case 0: ""
      case 1: ", 1 proposal waiting"
      default: ", \(waiting) proposals waiting"
      }
    return "Tiny Bouncer: \(words)\(proposals)"
  }
}
