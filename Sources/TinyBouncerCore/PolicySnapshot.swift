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
  /// The rules left out of `entries`, kept only to explain a verdict.
  private let setAside: [(entry: Entry, reason: InactiveReason)]
  private let mode: OperationMode
  private let filter: FilterState
  /// Whether a rule taking part names the process or the helper behind a connection, by code ID or
  /// path: when none does, a verdict needs no code identity, and the filter need not wait for a
  /// lookup.
  public let namesProcesses: Bool
  /// Whether the verdict of a connection no rule decides depends on how risky its program is
  /// (`OperationMode.alertOnRisk`), so the filter needs the code identity lookup for it even when
  /// no rule names a process.
  public let readsProgramRisk: Bool

  /// Keeps the rules that are enabled and belong to every profile or to `activeProfile`.
  public init(
    rules: some Sequence<Rule>, activeProfile: String?, mode: OperationMode, filter: FilterState,
    generation: Int
  ) {
    var entries: [Entry] = []
    var setAside: [(entry: Entry, reason: InactiveReason)] = []
    for rule in rules {
      let expires: Date? = if case .until(let date) = rule.lifetime { date } else { nil }
      let entry = Entry(ruleID: rule.id, definition: rule.definition, expires: expires)
      if !rule.enabled {
        setAside.append((entry, .disabled))
      } else if let profile = rule.profile, profile != activeProfile {
        setAside.append((entry, .otherProfile))
      } else {
        entries.append(entry)
      }
    }
    self.entries = entries
    self.setAside = setAside
    namesProcesses = entries.contains { $0.definition.process != .any || $0.definition.via != nil }
    readsProgramRisk = mode == .alertOnRisk
    self.mode = mode
    self.filter = filter
    self.generation = generation
  }

  /// Whether connections are filtered at `now`: false while the filter is off or its pause has
  /// not ended, when `evaluate` allows everything without looking at a rule.
  public func filters(at now: Date) -> Bool {
    filter.asOf(now) == .running
  }

  /// The entries that take part in a decision at `now`: those whose `until` date is still ahead.
  private func entries(inForceAt now: Date) -> some Sequence<Entry> {
    entries.lazy.filter { $0.expires.map { now < $0 } ?? true }
  }

  /// What happens to `connection` at `now`.
  ///
  /// While the filter is off or paused, traffic is not filtered: every connection is allowed, for
  /// that reason. Otherwise the winning rule's action decides, with entries that expire at or
  /// before `now` left out; an `ask` rule, or no rule at all, gets the mode's verdict: `ask` in
  /// `alert`, `ask` in `alertOnRisk` for a risky program and `allow` for any other,
  /// `allow` in `silentAllow`, `deny` in `silentDeny`.
  public func evaluate(_ connection: ConnectionAttempt, at now: Date) -> Evaluation {
    switch filter.asOf(now) {
    case .off:
      return Evaluation(verdict: .allow, reason: .filterOff, generation: generation)
    case .paused(let until):
      return Evaluation(
        verdict: .allow, reason: .filterPaused(until: until), generation: generation)
    case .running:
      break
    }
    let decision = Decision(for: connection, among: entries(inForceAt: now))
    guard let winner = decision.winner else {
      return Evaluation(
        verdict: mode.verdict(risky: connection.isRisky), reason: .noRule(mode),
        generation: generation)
    }
    let verdict: Evaluation.Verdict =
      switch winner.definition.action {
      case .allow: .allow
      case .deny: .deny
      case .ask: mode.verdict(risky: connection.isRisky)
      }
    return Evaluation(verdict: verdict, reason: .rule(decision), generation: generation)
  }

  /// What `evaluate` decides for `connection` at `now`, with the rules that cover the connection
  /// without deciding it.
  ///
  /// The evaluation is `evaluate`'s own. When a rule decided, `outranked` holds the other entries
  /// in force that cover the connection, ranked by the precedence that picked the winner. While
  /// the filter is off or paused no rule is consulted, so both lists are empty.
  public func explain(_ connection: ConnectionAttempt, at now: Date) -> Explanation {
    let evaluation = evaluate(connection, at: now)
    switch evaluation.reason {
    case .filterOff, .filterPaused:
      return Explanation(evaluation: evaluation, outranked: [], inactive: [])
    case .rule, .noRule:
      break
    }
    var outranked: [Explanation.Outranked] = []
    if case .rule(let decision) = evaluation.reason, let winner = decision.winner {
      outranked = Decision.ranking(for: connection, among: entries(inForceAt: now))
        .filter { $0 != winner }
        .map { Explanation.Outranked(entry: $0, lostOn: Decision.step(winner, beats: $0)) }
    }
    let expired = entries.filter { $0.expires.map { $0 <= now } ?? false }
      .map { (entry: $0, reason: InactiveReason.expired) }
    let candidates = setAside + expired
    let reasons = Dictionary(candidates.map { ($0.entry, $0.reason) }) { first, _ in first }
    let inactive = Decision.ranking(for: connection, among: candidates.map(\.entry)).map {
      Explanation.Inactive(entry: $0, reason: reasons[$0] ?? .disabled)
    }
    return Explanation(evaluation: evaluation, outranked: outranked, inactive: inactive)
  }

  /// Why a rule takes no part in deciding at a given moment.
  public enum InactiveReason: String, Hashable, Sendable, Codable, CaseIterable {
    /// Switched off by the user.
    case disabled
    /// It belongs to a profile other than the active one.
    case otherProfile
    /// Its `until` date has come.
    case expired
  }

  /// A verdict and the rules behind it: what `explain` answers.
  public struct Explanation: Hashable, Sendable {
    /// A rule in force that covers the connection and lost to the winner.
    public struct Outranked: Hashable, Sendable {
      public let entry: Entry
      /// The first precedence step on which the winner beats this entry: the step `Decision`
      /// names when the two are the only entries that cover the connection.
      public let lostOn: PrecedenceStep
    }

    /// A rule that covers the connection but takes no part in deciding it.
    public struct Inactive: Hashable, Sendable {
      public let entry: Entry
      /// The first of disabled, another profile and expired that applies.
      public let reason: InactiveReason
    }

    /// Exactly what `evaluate` gives for the same connection and moment.
    public let evaluation: Evaluation
    /// The entries in force that cover the connection, other than the winner, best first. Empty
    /// unless a rule decided.
    public let outranked: [Outranked]
    /// The rules that cover the connection but are not in force at that moment, ranked among
    /// themselves by the same precedence, best first.
    public let inactive: [Inactive]
  }
}

/// What a snapshot decided for one connection, why, and which snapshot decided it.
public struct Evaluation: Hashable, Sendable {
  /// What happens to the connection.
  public enum Verdict: String, Hashable, Sendable, Codable, CaseIterable {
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
  fileprivate func verdict(risky: Bool) -> Evaluation.Verdict {
    switch self {
    case .alert: .ask
    case .alertOnRisk: risky ? .ask : .allow
    case .silentAllow: .allow
    case .silentDeny: .deny
    }
  }
}
