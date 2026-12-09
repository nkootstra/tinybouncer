import Foundation

/// The steps that rank two rules matching the same connection, in the order they are compared.
/// The first step on which the rules differ decides; later steps are not looked at.
public enum PrecedenceStep: String, Hashable, Sendable, Codable, CaseIterable {
  /// A `high` priority rule beats a `normal` one.
  case priority
  /// IP range beats exact host, which beats domain, then local network, then any remote.
  case remoteKind
  /// A smaller IP range, or a domain with more labels, beats a broader one of the same kind.
  case remoteSpecificity
  /// Fewer ports beats more; any port counts as all 65,536.
  case portCount
  /// A specific protocol beats any protocol.
  case `protocol`
  /// A specific process beats any process.
  case process
  /// A rule with a via process beats one without.
  case via
  /// A specific owner beats anyone.
  case owner
  /// One direction beats both.
  case direction
  /// Deny beats allow and ask.
  case denyWins
  /// Allow beats ask.
  case askLoses
  /// The final tie-break between otherwise equal rules: the lower id, compared byte by byte.
  /// Equal rules up to here have the same action, so this never changes the verdict.
  case ruleID

  /// Every step except `ruleID`, which compares ids rather than strengths.
  fileprivate static let ranked = allCases.filter { $0 != .ruleID }
}

/// The outcome of deciding a connection against a set of rules: which rule wins, and the
/// precedence step that made it beat the runner-up, so a verdict can be explained.
///
/// Only rules that are `enabled` and `approved` and match the connection take part. The outcome
/// does not depend on the order of the rules.
public enum Decision: Hashable, Sendable {
  /// No rule covers the connection.
  case noMatch
  /// Exactly one rule covers the connection.
  case onlyMatch(Rule)
  /// Several rules cover the connection; `runnerUp` is the second best.
  case won(Rule, runnerUp: Rule, decidedBy: PrecedenceStep)

  public init(for connection: ConnectionAttempt, among rules: some Sequence<Rule>) {
    // One pass keeping the best two, so deciding never sorts or allocates.
    var best: Rule?
    var second: Rule?
    for rule in rules where rule.enabled && rule.approved && rule.definition.matches(connection) {
      guard let leader = best else {
        best = rule
        continue
      }
      if rule.beats(leader) {
        second = leader
        best = rule
      } else if second.map(rule.beats) ?? true {
        second = rule
      }
    }
    switch (best, second) {
    case (nil, _):
      self = .noMatch
    case (let winner?, nil):
      self = .onlyMatch(winner)
    case (let winner?, let runnerUp?):
      let step = winner.contest(with: runnerUp)?.step ?? .ruleID
      self = .won(winner, runnerUp: runnerUp, decidedBy: step)
    }
  }

  /// The rule whose action applies, or nil when no rule matched.
  public var winner: Rule? {
    switch self {
    case .noMatch: nil
    case .onlyMatch(let rule), .won(let rule, _, _): rule
    }
  }
}

extension Rule {
  fileprivate func beats(_ other: Rule) -> Bool {
    contest(with: other)?.wins ?? false
  }

  /// The first step on which the two rules differ and whether `self` wins it; nil only when
  /// both rules share an id and tie on every other step.
  fileprivate func contest(with other: Rule) -> (step: PrecedenceStep, wins: Bool)? {
    for step in PrecedenceStep.ranked {
      let mine = definition.strength(at: step)
      let theirs = other.definition.strength(at: step)
      if mine != theirs { return (step, mine > theirs) }
    }
    guard id != other.id else { return nil }
    let precedes = withUnsafeBytes(of: id.uuid) { mine in
      withUnsafeBytes(of: other.id.uuid) { theirs in mine.lexicographicallyPrecedes(theirs) }
    }
    return (.ruleID, precedes)
  }
}

extension RuleDefinition {
  /// How strongly a rule with this definition claims a connection on one step; higher wins.
  fileprivate func strength(at step: PrecedenceStep) -> Int {
    switch step {
    case .priority: priority == .high ? 1 : 0
    case .remoteKind: remote.kindRank
    case .remoteSpecificity: remote.specificity
    case .portCount: -ports.count
    case .protocol: `protocol` == .any ? 0 : 1
    case .process: process == .any ? 0 : 1
    case .via: via == nil ? 0 : 1
    case .owner: owner == .anyone ? 0 : 1
    case .direction: direction == .both ? 0 : 1
    case .denyWins: action == .deny ? 1 : 0
    case .askLoses: action == .ask ? 0 : 1
    case .ruleID: 0
    }
  }
}

extension RemoteMatch {
  fileprivate var kindRank: Int {
    switch self {
    case .ip: 4
    case .host: 3
    case .domain: 2
    case .localNetwork: 1
    case .any: 0
    }
  }

  /// Only compared between remotes of the same kind.
  fileprivate var specificity: Int {
    switch self {
    case .ip(let range): range.prefixLength - range.network.bitWidth
    case .domain(let domain): Hostname.labelCount(domain.text)
    case .any, .localNetwork, .host: 0
    }
  }
}

extension PortMatch {
  fileprivate var count: Int {
    guard let ranges else { return 1 << 16 }
    return ranges.reduce(0) { $0 + Int($1.upperBound) - Int($1.lowerBound) + 1 }
  }
}
