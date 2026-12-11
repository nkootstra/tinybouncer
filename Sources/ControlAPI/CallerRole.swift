/// What a caller of the Control API may do. Each role can do everything the roles below it can.
///
/// The service derives a caller's role from the caller's code signature and user, never from the
/// request, which is why no request has a field for it.
public enum CallerRole: String, Hashable, Sendable, Codable, CaseIterable, Comparable {
  /// Sees everything the user may see: status, rules, connections and history.
  case reader
  /// A reader that can also file proposals and make changes that only tighten policy.
  case agent
  /// Today the same as `agent` for rules. It cannot answer connection alerts: a terminal alone
  /// never proves a person, so answering is for `admin` only.
  case `operator`
  /// Can make any rule or mode change.
  case editor
  /// Can also change settings and roles, answer connection alerts, and uninstall.
  case admin

  public static func < (lhs: CallerRole, rhs: CallerRole) -> Bool {
    lhs.rank < rhs.rank
  }

  private var rank: Int {
    switch self {
    case .reader: 0
    case .agent: 1
    case .operator: 2
    case .editor: 3
    case .admin: 4
    }
  }
}
