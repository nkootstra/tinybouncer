import Foundation

/// The rules in force and what the firewall does with traffic, as one immutable value: what the
/// filter decides each connection from, without I/O and without waiting on anyone.
///
/// It never reads a clock. The caller passes the time of each evaluation, and a rule whose `until`
/// date or a pause that has run out by then is treated as gone, so the same snapshot and time
/// always give the same verdict. Removing expired rules is the service's work; until it publishes
/// the next snapshot, this one keeps deciding correctly.
public struct PolicySnapshot: Sendable {
  /// One rule as a snapshot holds it: what decides traffic, and until when.
  public struct Entry: Hashable, Sendable {
    public let ruleID: UUID
    public let definition: RuleDefinition
    /// The moment the entry stops taking part, from an `until` lifetime; nil when no date ends it.
    public let expires: Date?

    public init(ruleID: UUID, definition: RuleDefinition, expires: Date? = nil) {
      self.ruleID = ruleID
      self.definition = definition
      self.expires = expires
    }
  }

  /// Which snapshot this is: the service counts up with every snapshot it publishes, so an
  /// evaluation names the rules it came from.
  public let generation: Int
  private let entries: [Entry]
  private let mode: OperationMode
  private let filter: FilterState

  /// Keeps the rules that are enabled and belong to every profile or to `activeProfile`.
  public init(
    rules: some Sequence<Rule>, activeProfile: String?, mode: OperationMode, filter: FilterState,
    generation: Int
  ) {
    entries = rules.compactMap { rule in
      guard rule.enabled, rule.profile == nil || rule.profile == activeProfile else { return nil }
      let expires: Date? = if case .until(let date) = rule.lifetime { date } else { nil }
      return Entry(ruleID: rule.id, definition: rule.definition, expires: expires)
    }
    self.mode = mode
    self.filter = filter
    self.generation = generation
  }

  /// What happens to `connection` at `now`.
  ///
  /// While the filter is off or paused, traffic is not filtered: every connection is allowed, for
  /// that reason. Otherwise the winning rule's action decides, with entries that expire at or
  /// before `now` left out; an `ask` rule, or no rule at all, gets the mode's verdict: `ask` in
  /// `alert`, `allow` in `silentAllow`, `deny` in `silentDeny`.
  public func evaluate(_ connection: ConnectionAttempt, at now: Date) -> Evaluation {
    switch filter {
    case .off:
      return Evaluation(verdict: .allow, reason: .filterOff, generation: generation)
    case .paused(let until) where now < until:
      return Evaluation(
        verdict: .allow, reason: .filterPaused(until: until), generation: generation)
    case .running, .paused:
      break
    }
    let decision = Decision(
      for: connection, among: entries.lazy.filter { $0.expires.map { now < $0 } ?? true })
    guard let winner = decision.winner else {
      return Evaluation(verdict: mode.verdict, reason: .noRule(mode), generation: generation)
    }
    let verdict: Evaluation.Verdict =
      switch winner.definition.action {
      case .allow: .allow
      case .deny: .deny
      case .ask: mode.verdict
      }
    return Evaluation(verdict: verdict, reason: .rule(decision), generation: generation)
  }
}

/// What a snapshot decided for one connection, why, and which snapshot decided it.
public struct Evaluation: Hashable, Sendable {
  /// What happens to the connection.
  public enum Verdict: String, Hashable, Sendable, CaseIterable {
    case allow
    case deny
    /// Hold the connection and ask the user.
    case ask
  }

  /// Why the verdict is what it is.
  public enum Reason: Hashable, Sendable {
    /// Filtering is off, so the connection is allowed.
    case filterOff
    /// Filtering is paused until the date, so the connection is allowed.
    case filterPaused(until: Date)
    /// A rule covers the connection. Its action is the verdict, except that an `ask` rule in a
    /// silent mode gets the mode's verdict.
    case rule(Decision)
    /// No rule covers the connection, so the mode decides.
    case noRule(OperationMode)
  }

  public let verdict: Verdict
  public let reason: Reason
  /// The `generation` of the snapshot that decided.
  public let generation: Int

  public init(verdict: Verdict, reason: Reason, generation: Int) {
    self.verdict = verdict
    self.reason = reason
    self.generation = generation
  }
}

extension OperationMode {
  fileprivate var verdict: Evaluation.Verdict {
    switch self {
    case .alert: .ask
    case .silentAllow: .allow
    case .silentDeny: .deny
    }
  }
}
