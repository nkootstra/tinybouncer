import ExtensionLogic

/// What a flow's verdict badge says and how it looks: decided from the record alone.
///
/// Words and style carry the state, so colour is never the only signal.
public struct VerdictBadge: Equatable, Sendable {
  public enum Kind: String, Equatable, Sendable, CaseIterable {
    case allowed
    case dropped
    /// The rules' verdict was to ask a person.
    case alerted
    /// A deny rule matched while the filter only shadows: the flow went through.
    case wouldDrop
  }

  /// How the badge is drawn: a view maps each onto colours.
  public enum Look: Equatable, Sendable {
    case neutral
    case red
    case orange
    /// Red outline, no fill: it did not happen.
    case redOutline
  }

  public let kind: Kind

  public init(_ record: FlowRecord) {
    if record.verdict == .drop || record.policy?.drops == true {
      kind = .dropped
    } else if let policy = record.policy, policy.verdict == .deny, policy.reason == .denyRule {
      kind = .wouldDrop
    } else if record.policy?.verdict == .ask {
      kind = .alerted
    } else {
      kind = .allowed
    }
  }

  public var label: String {
    switch kind {
    case .allowed: "Allowed"
    case .dropped: "Dropped"
    case .alerted: "Alerted"
    case .wouldDrop: "Would drop"
    }
  }

  public var look: Look {
    switch kind {
    case .allowed: .neutral
    case .dropped: .red
    case .alerted: .orange
    case .wouldDrop: .redOutline
    }
  }
}
