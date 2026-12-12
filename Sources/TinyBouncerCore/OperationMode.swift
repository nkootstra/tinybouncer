/// What happens to a connection no rule covers. An `ask` rule asks in `alert`, and in
/// `alertOnRisk` when the program is risky; in a silent mode it gets the mode's verdict, as if no
/// rule covered the connection.
public enum OperationMode: String, Hashable, Sendable, Codable, CaseIterable {
  /// Hold the connection and ask the user.
  case alert
  /// Hold the connection and ask the user only when the program is risky
  /// (`ConnectionAttempt.isRisky`): unsigned, ad-hoc, or otherwise not vouched for. Any other
  /// program is allowed without asking. People see it as "Quiet".
  case alertOnRisk
  /// Allow it without asking.
  case silentAllow
  /// Deny it without asking.
  case silentDeny
}
