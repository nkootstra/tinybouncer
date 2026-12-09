/// What happens to a connection no rule covers. An `ask` rule asks only in `alert`; in a silent
/// mode it gets the mode's verdict, as if no rule covered the connection.
public enum OperationMode: String, Hashable, Sendable, Codable, CaseIterable {
  /// Hold the connection and ask the user.
  case alert
  /// Allow it without asking.
  case silentAllow
  /// Deny it without asking.
  case silentDeny
}
