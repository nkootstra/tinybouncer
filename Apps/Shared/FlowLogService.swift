import Foundation

/// What the system extension serves the app over XPC, and only the app: the recent flows, and a
/// wait for a change to the connection alerts. Neither changes anything, and nothing the app sends
/// is read but the revision it names. In both targets, so both sides build the same interface.
@objc protocol FlowLogService {
  /// Replies with the recent flows and counters, a `FlowSnapshot` encoded as JSON, or empty data
  /// when it could not be encoded.
  func recentFlows(reply: @escaping @Sendable (Data) -> Void)

  /// Replies with the alerts' revision once it is not `since`: at once when it is not, else when
  /// the alerts change, or after `AlertWaits.longest`. The app lists the alerts through the
  /// Control API, which says what they are; this only says when to look. While a wait is open the
  /// extension holds flows for the app to answer.
  func waitForAlertChange(since: Int, reply: @escaping @Sendable (Int) -> Void)
}
