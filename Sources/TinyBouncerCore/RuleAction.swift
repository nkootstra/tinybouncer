/// What a rule does with a connection it matches.
///
/// The raw values are its JSON encoding.
public enum RuleAction: String, Codable, Sendable, CaseIterable {
  case allow
  case deny
  case ask
}
