import Foundation
import Testing
import TinyBouncerCore

/// SplitMix64: a tiny seeded generator, so a failure reproduces exactly.
private struct SeededGenerator: RandomNumberGenerator {
  var state: UInt64

  mutating func next() -> UInt64 {
    state &+= 0x9E37_79B9_7F4A_7C15
    var mixed = state
    mixed = (mixed ^ (mixed >> 30)) &* 0xBF58_476D_1CE4_E5B9
    mixed = (mixed ^ (mixed >> 27)) &* 0x94D0_49BB_1331_11EB
    return mixed ^ (mixed >> 31)
  }

  mutating func uuid() -> UUID {
    var words = (next(), next())
    return withUnsafeBytes(of: &words) { UUID(uuid: $0.load(as: uuid_t.self)) }
  }
}

/// Small pools, so that matches and ties on many precedence steps are common.
private let remotes: [RemoteMatch] = [
  .any, .localNetwork, .host("api.example.com"), .domain("example.com"),
  .domain("api.example.com"), ipRange("192.0.2.0/24"), ipRange("192.0.2.7"), ipRange("10.0.0.0/8"),
]
private let portSets: [PortMatch] = [
  .any, ports(PortRange(443)), ports(PortRange(80), PortRange(443)),
  ports(PortRange(1, through: 1024)!),
]
private let connections = [
  connection(host: "api.example.com", ip: "192.0.2.7"),
  connection(host: "api.example.com", ip: "192.0.2.7", via: helper),
  connection(host: "www.example.com", ip: "10.1.2.3", port: 80),
  connection(ip: "192.168.1.20", protocol: .udp, direction: .incoming),
]

private func randomRule(_ generator: inout SeededGenerator) -> Rule {
  rule(
    id: generator.uuid(),
    process: [.any, .codeID(browserCodeID)].randomElement(using: &generator)!,
    via: [nil, nil, .codeID(helperCodeID)].randomElement(using: &generator)!,
    owner: [.anyone, .me].randomElement(using: &generator)!,
    remote: remotes.randomElement(using: &generator)!,
    ports: portSets.randomElement(using: &generator)!,
    protocol: [.any, .tcp].randomElement(using: &generator)!,
    direction: [.both, .outgoing].randomElement(using: &generator)!,
    action: RuleAction.allCases.randomElement(using: &generator)!,
    priority: [.normal, .normal, .high].randomElement(using: &generator)!,
    lifetime: [.forever, .forever, .until(moment(&generator))].randomElement(using: &generator)!,
    profile: [nil, nil, "Work", "Home"].randomElement(using: &generator)!,
    enabled: Int.random(in: 0..<10, using: &generator) > 0)
}

/// A few whole hours apart, so an evaluation often falls exactly on an expiry or the end of a
/// pause.
private let start = Date(timeIntervalSince1970: 1_790_000_000)

private func moment(_ generator: inout SeededGenerator) -> Date {
  start + TimeInterval(Int.random(in: -1...1, using: &generator) * 3600)
}

private func randomRules(_ generator: inout SeededGenerator) -> [Rule] {
  (0..<Int.random(in: 0...10, using: &generator)).map { _ in randomRule(&generator) }
}

@Test func decisionDoesNotDependOnRuleOrder() {
  var generator = SeededGenerator(state: 0x7469_6E79_626F_756E)
  var contested = 0
  let trials = 500
  for _ in 0..<trials {
    let entries = randomRules(&generator).map(\.entry)
    let attempt = connections.randomElement(using: &generator)!
    let decision = Decision(for: attempt, among: entries)
    if case .won = decision { contested += 1 }
    for _ in 0..<5 {
      let shuffled = entries.shuffled(using: &generator)
      #expect(Decision(for: attempt, among: shuffled) == decision)
    }
  }
  // Guards against a generator change that quietly stops producing competing matches.
  #expect(contested > trials / 3)
}

/// What a snapshot should decide, worked out by hand: the rules in force filtered out of all of
/// them, precedence among those, and the filter state and mode around it.
private func referenceEvaluation(
  of attempt: ConnectionAttempt, rules: [Rule], activeProfile: String?, mode: OperationMode,
  filter: FilterState, at now: Date, generation: Int
) -> (Evaluation, excluded: Int) {
  if filter == .off {
    return (Evaluation(verdict: .allow, reason: .filterOff, generation: generation), 0)
  }
  if case .paused(let until) = filter, now < until {
    return (
      Evaluation(verdict: .allow, reason: .filterPaused(until: until), generation: generation), 0
    )
  }
  let inForce = rules.filter { rule in
    guard rule.enabled else { return false }
    if let profile = rule.profile, profile != activeProfile { return false }
    if case .until(let end) = rule.lifetime, end <= now { return false }
    return true
  }
  let modeVerdict: Evaluation.Verdict =
    switch mode {
    case .alert: .ask
    case .silentAllow: .allow
    case .silentDeny: .deny
    }
  let decision = Decision(for: attempt, among: inForce.map(\.entry))
  let excluded =
    rules.filter { $0.definition.matches(attempt) }.count
    - inForce.filter { $0.definition.matches(attempt) }.count
  guard let winner = decision.winner else {
    return (
      Evaluation(verdict: modeVerdict, reason: .noRule(mode), generation: generation), excluded
    )
  }
  let verdict: Evaluation.Verdict =
    switch winner.definition.action {
    case .allow: .allow
    case .deny: .deny
    case .ask: modeVerdict
    }
  return (Evaluation(verdict: verdict, reason: .rule(decision), generation: generation), excluded)
}

/// For random rules, profile, mode, filter state and time, a snapshot decides what the reference
/// does, whatever order it was given the rules in.
@Test func snapshotDecidesLikeTheReference() {
  var generator = SeededGenerator(state: 0x736E_6170_7368_6F74)
  var reasons: [String: Int] = [:]
  var excludedMatches = 0
  let trials = 2000
  for generation in 0..<trials {
    let rules = randomRules(&generator)
    let attempt = connections.randomElement(using: &generator)!
    let activeProfile = [nil, "Work", "Home"].randomElement(using: &generator)!
    let mode = OperationMode.allCases.randomElement(using: &generator)!
    let filter = [FilterState.running, .running, .off, .paused(until: moment(&generator))]
      .randomElement(using: &generator)!
    let now = moment(&generator)
    let (expected, excluded) = referenceEvaluation(
      of: attempt, rules: rules, activeProfile: activeProfile, mode: mode, filter: filter,
      at: now, generation: generation)
    for order in [rules, rules.shuffled(using: &generator)] {
      let snapshot = PolicySnapshot(
        rules: order, activeProfile: activeProfile, mode: mode, filter: filter,
        generation: generation)
      #expect(snapshot.evaluate(attempt, at: now) == expected)
    }
    excludedMatches += excluded
    let reason =
      switch expected.reason {
      case .filterOff: "filterOff"
      case .filterPaused: "filterPaused"
      case .rule: "rule \(expected.verdict)"
      case .noRule: "noRule \(expected.verdict)"
      }
    reasons[reason, default: 0] += 1
  }
  // Guards against a generator change that quietly stops reaching every kind of outcome, or
  // stops offering rules that match but are not in force.
  #expect(reasons.count == 8)
  #expect(reasons.values.allSatisfy { $0 > trials / 50 })
  #expect(excludedMatches > trials / 4)
}

/// For random rules, profile, mode, filter state and time, an explanation holds `evaluate`'s own
/// evaluation, and its lists are what deciding again gives: take the winner away and the next
/// outranked rule wins, each outranked rule loses to the winner on the step `Decision` names for
/// the two alone, and the rules not in force are exactly those the reference leaves out.
@Test func explanationAgreesWithDecidingAgain() {
  var generator = SeededGenerator(state: 0x6578_706C_6169_6E73)
  var outranked = 0
  var inactive: [PolicySnapshot.InactiveReason: Int] = [:]
  var steps: Set<PrecedenceStep> = []
  let trials = 2000
  for generation in 0..<trials {
    let rules = randomRules(&generator)
    let attempt = connections.randomElement(using: &generator)!
    let activeProfile = [nil, "Work", "Home"].randomElement(using: &generator)!
    let mode = OperationMode.allCases.randomElement(using: &generator)!
    let filter = [FilterState.running, .running, .off, .paused(until: moment(&generator))]
      .randomElement(using: &generator)!
    let now = moment(&generator)
    let snapshot = PolicySnapshot(
      rules: rules, activeProfile: activeProfile, mode: mode, filter: filter,
      generation: generation)
    let explanation = snapshot.explain(attempt, at: now)
    #expect(explanation.evaluation == snapshot.evaluate(attempt, at: now))
    let shuffled = PolicySnapshot(
      rules: rules.shuffled(using: &generator), activeProfile: activeProfile, mode: mode,
      filter: filter, generation: generation)
    #expect(shuffled.explain(attempt, at: now) == explanation)

    // The rules not in force, with the first reason that applies, written out here.
    let covering = rules.filter { $0.definition.matches(attempt) }
    let expectedInactive: [PolicySnapshot.Entry: PolicySnapshot.InactiveReason] =
      filter.asOf(now) != .running
      ? [:]
      : Dictionary(
        uniqueKeysWithValues: covering.compactMap { rule in
          if !rule.enabled { return (rule.entry, .disabled) }
          if let profile = rule.profile, profile != activeProfile {
            return (rule.entry, .otherProfile)
          }
          if case .until(let end) = rule.lifetime, end <= now { return (rule.entry, .expired) }
          return nil
        })
    #expect(
      Dictionary(uniqueKeysWithValues: explanation.inactive.map { ($0.entry, $0.reason) })
        == expectedInactive)
    #expect(explanation.inactive.count == expectedInactive.count)
    for (better, worse) in zip(explanation.inactive, explanation.inactive.dropFirst()) {
      #expect(Decision(for: attempt, among: [worse.entry, better.entry]).winner == better.entry)
    }
    for item in explanation.inactive { inactive[item.reason, default: 0] += 1 }

    guard case .rule(let decision) = explanation.evaluation.reason, let winner = decision.winner
    else {
      #expect(explanation.outranked.isEmpty)
      continue
    }
    var remaining = covering.map(\.entry).filter { expectedInactive[$0] == nil }
    var deciders: [PolicySnapshot.Entry] = []
    while let next = Decision(for: attempt, among: remaining).winner {
      deciders.append(next)
      remaining.removeAll { $0 == next }
    }
    #expect(deciders == [winner] + explanation.outranked.map(\.entry))
    for loser in explanation.outranked {
      #expect(
        Decision(for: attempt, among: [loser.entry, winner])
          == .won(winner, runnerUp: loser.entry, decidedBy: loser.lostOn))
      steps.insert(loser.lostOn)
    }
    if case .won(_, let runnerUp, let step) = decision {
      #expect(explanation.outranked.first?.entry == runnerUp)
      #expect(explanation.outranked.first?.lostOn == step)
    }
    outranked += explanation.outranked.count
  }
  // Guards against a generator change that quietly stops producing rules that lose on several
  // steps, or rules not in force for each reason.
  #expect(outranked > trials / 5)
  #expect(steps.count >= 6)
  #expect(inactive.count == 3)
  #expect(inactive.values.allSatisfy { $0 > trials / 50 })
}
