/// What a rule does with a connection it matches.
///
/// The raw values are part of the `.tinybouncer-rules` file format.
public enum RuleAction: String, Codable, Sendable, CaseIterable {
  case allow
  case deny
  case ask
}
