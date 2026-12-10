import Foundation

/// What the system extension serves the app over XPC: read only, and nothing the app sends is
/// read. In both targets, so both sides build the same interface.
@objc protocol FlowLogService {
  /// Replies with the recent flows and counters, a `FlowSnapshot` encoded as JSON, or empty data
  /// when it could not be encoded.
  func recentFlows(reply: @escaping @Sendable (Data) -> Void)
}
