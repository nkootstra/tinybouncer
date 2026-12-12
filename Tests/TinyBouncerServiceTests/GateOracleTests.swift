import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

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

  mutating func pick<Element>(_ choices: [Element]) -> Element {
    choices.randomElement(using: &self)!
  }
}

private let browserCodeID = CodeID("ABCDE12345/com.example.browser")!
private let helper = ProcessIdentity(
  codeID: CodeID("ABCDE12345/com.example.helper")!, path: "/usr/libexec/example-helper")

/// Small pools, so that new rules often compete with the rules already there.
private let remotes: [RemoteMatch] = [
  .any, .localNetwork, .host("api.example.com"), .domain("example.com"),
  .ip(IPRange("192.0.2.0/24")!), .ip(IPRange("10.0.0.0/8")!),
]
private let portSets: [PortMatch] = [.any, .only([PortRange(443)]), .only([PortRange(80)])]

/// Each connection twice, from a trusted program and from a risky one, which only `alertOnRisk`
/// tells apart.
private let connections: [ConnectionAttempt] = [
  ("api.example.com", "192.0.2.7", UInt16(443), NetworkProtocol.tcp, Direction.outgoing, nil),
  ("api.example.com", "192.0.2.7", 443, .tcp, .outgoing, helper),
  ("www.example.com", "10.1.2.3", 80, .tcp, .outgoing, nil),
  (nil, "192.168.1.20", 53, .udp, .incoming, nil),
].map { host, ip, port, networkProtocol, direction, via in
  ConnectionAttempt(
    process: ProcessIdentity(codeID: browserCodeID, path: "/Applications/Example Browser.app"),
    via: via, owner: .me, remoteHostname: host, remoteAddress: InternetAddress(ip), port: port,
    protocol: networkProtocol, direction: direction)
}.flatMap { trusted in
  var risky = trusted
  risky.isRisky = true
  return [trusted, risky]
}

private let start = Date(timeIntervalSince1970: 1_790_000_000)

/// A few whole hours apart, so a time often falls exactly on an expiry or the end of a pause.
private func moment(_ generator: inout SeededGenerator) -> Date {
  start + TimeInterval(Int.random(in: -1...1, using: &generator) * 3600)
}

private func randomDefinition(_ generator: inout SeededGenerator) -> RuleDefinition {
  RuleDefinition(
    process: generator.pick([.any, .codeID(browserCodeID)]),
    via: generator.pick([nil, nil, .codeID(CodeID("ABCDE12345/com.example.helper")!)]),
    owner: generator.pick([.anyone, .me]), remote: generator.pick(remotes),
    ports: generator.pick(portSets), protocol: generator.pick([.any, .tcp]),
    direction: generator.pick([.both, .outgoing]), action: generator.pick(RuleAction.allCases),
    priority: generator.pick([.normal, .normal, .high]))
}

private func randomLifetime(_ generator: inout SeededGenerator) -> RuleLifetime {
  generator.pick([.forever, .forever, .until(moment(&generator))])
}

private func randomRule(_ generator: inout SeededGenerator) -> Rule {
  Rule(
    id: generator.uuid(), definition: randomDefinition(&generator),
    lifetime: randomLifetime(&generator), profile: generator.pick([nil, nil, "Work"]),
    enabled: Int.random(in: 0..<10, using: &generator) > 0, origin: .user, createdBy: "test",
    createdAt: start)
}

/// deny < ask < allow: how much a verdict lets through.
private func openness(_ verdict: Evaluation.Verdict) -> Int {
  switch verdict {
  case .deny: 0
  case .ask: 1
  case .allow: 2
  }
}

/// A change to try, named for the case it stands for, so the counts below can say which cases
/// were exercised.
private struct Trial {
  let name: String
  let change: PolicyChange
}

/// A random change against `rules`: a new rule, the removal of one that is there, or an update of
/// one, at the revision it has. Updates are made on purpose, case by case, since random rules
/// would hardly ever differ in one field only; to make each case possible, the rule it updates is
/// first given the action or the enabled state the case needs.
private func randomTrial(_ generator: inout SeededGenerator, rules: inout [Rule]) -> Trial {
  let choice = rules.isEmpty ? 0 : Int.random(in: 0..<3, using: &generator)
  if choice == 0 {
    let new = NewRule(
      definition: randomDefinition(&generator), lifetime: randomLifetime(&generator),
      enabled: Int.random(in: 0..<10, using: &generator) > 0)
    return Trial(name: "add \(new.definition.action)", change: .addRule(new))
  }
  let index = Int.random(in: rules.indices, using: &generator)
  if choice == 1 {
    let rule = rules[index]
    return Trial(
      name: "remove \(rule.definition.action)",
      change: .removeRule(id: rule.id, ifRevision: rule.revision))
  }
  var rule = rules[index]
  let action = rule.definition.action
  let name: String
  let set: RuleUpdate
  switch Int.random(in: 0..<7, using: &generator) {
  case 0:
    rule.enabled = true
    name = "disable \(action)"
    set = RuleUpdate(enabled: false)
  case 1:
    rule.enabled = false
    name = "enable \(action)"
    set = RuleUpdate(enabled: true)
  case 2:
    var definition = rule.definition
    definition.action = generator.pick(RuleAction.allCases.filter { $0 != action })
    name = "\(action) to \(definition.action)"
    set = RuleUpdate(definition: definition)
  case 3:
    name = "notes of \(action)"
    set = RuleUpdate(notes: "Rewritten \(Int.random(in: 0..<1000, using: &generator))")
  case 4:
    name = "lifetime of \(action)"
    set = RuleUpdate(lifetime: randomLifetime(&generator))
  case 5:
    name = "new definition"
    set = RuleUpdate(definition: randomDefinition(&generator))
  default:
    rule.enabled = true
    name = "disable \(action) + notes"
    set = RuleUpdate(enabled: false, notes: "Rewritten")
  }
  rules[index] = rule
  return Trial(name: name, change: .updateRule(id: rule.id, ifRevision: rule.revision, set: set))
}

/// How often a case was tried and called tightening, and how often some connection got a verdict
/// further up or down deny < ask < allow because of it.
private struct Counts {
  var tried = 0
  var calledTightening = 0
  var raised = 0
  var lowered = 0
}

/// The cases `effect` calls tightening. Each must be called so every time it is tried, and must
/// lower some verdict often enough for the oracle to have tested the claim.
private let tighteningCases = [
  "add deny", "remove allow", "disable allow", "enable deny", "allow to deny", "ask to deny",
]

/// Cases called widening that the oracle sees let some connection through more: each is widening
/// for a reason. Ask rules matter in fewer modes, so they widen less often; once is proof enough.
private let wideningCases = [
  "add allow", "add ask", "remove deny", "remove ask", "disable deny", "disable ask",
  "enable allow", "enable ask", "deny to allow", "deny to ask", "ask to allow", "new definition",
  "lifetime of allow", "lifetime of deny", "disable deny + notes",
]

/// Makes `attempt` on `state` through `authorize` and `PolicyState.apply`, the only way a change
/// reaches the policy, and compares what each connection gets before and after at random times,
/// each snapshot made from its own state's rules, mode and filter. Expects a change `effect` calls
/// tightening never to raise a verdict, and counts what it did under the attempt's name. Returns
/// without counting when the change cannot be made, such as a rule that is there already.
private func judge(
  _ attempt: Trial, on state: PolicyState, generation: Int,
  generator: inout SeededGenerator, counts: inout [String: Counts]
) throws {
  let change = attempt.change
  let classification = effect(of: change, on: state)
  guard
    case .apply(let authorized) = authorize(
      change, authority: .admin, requester: Caller(role: .admin, name: "test"), on: state)
  else {
    Issue.record("admin could not make \(change)")
    return
  }
  var after = state
  do {
    _ = try after.apply(
      [authorized], by: Caller(role: .admin, name: "test"), claiming: nil, at: start,
      newID: { UUID() })
  } catch {
    // A rule with the same definition is there already, or the update changes nothing, so
    // nothing changes.
    switch error {
    case .alreadyExists, .invalidRequest: return
    default: throw error
    }
  }
  counts[attempt.name, default: Counts()].tried += 1
  if classification == .tightening {
    counts[attempt.name, default: Counts()].calledTightening += 1
  }
  let snapshots = [state, after].map {
    PolicySnapshot(
      rules: $0.rules, activeProfile: $0.activeProfile, mode: $0.mode, filter: $0.filter,
      generation: generation)
  }
  var raised = false
  var lowered = false
  for connection in connections {
    let now = moment(&generator)
    let before = openness(snapshots[0].evaluate(connection, at: now).verdict)
    let changed = openness(snapshots[1].evaluate(connection, at: now).verdict)
    if classification == .tightening {
      #expect(
        changed <= before,
        "\(attempt.name): \(change) let \(connection) through more in \(state.mode), \(state.filter)"
      )
    }
    raised = raised || changed > before
    lowered = lowered || changed < before
  }
  if raised { counts[attempt.name, default: Counts()].raised += 1 }
  if lowered { counts[attempt.name, default: Counts()].lowered += 1 }
}

/// The oracle for `effect`: for random rules, modes, filter states, connections and times, a
/// change the gate calls tightening never lets a connection further up deny < ask < allow than
/// before. Checked by hand to fail when `effect` calls adding an allow rule, removing a deny or ask
/// rule, or disabling a deny rule tightening.
@Test func tighteningChangesNeverLetMoreThrough() throws {
  var generator = SeededGenerator(state: 0x6761_7465_6F72_6163)
  var classified: [ChangeEffect: Int] = [:]
  var counts: [String: Counts] = [:]
  let trials = 12000
  for trial in 0..<trials {
    let mode = generator.pick(OperationMode.allCases)
    let filter = generator.pick([FilterState.running, .running, .off, .paused(until: start)])
    let activeProfile = generator.pick([nil, "Work"])
    var rules = (0..<Int.random(in: 0...8, using: &generator)).map { _ in randomRule(&generator) }
    let attempt = randomTrial(&generator, rules: &rules)
    let state = PolicyState(
      rules: rules, filter: filter, mode: mode, activeProfile: activeProfile,
      extensionHealth: .healthy, productVersion: "0.1.0")
    classified[effect(of: attempt.change, on: state), default: 0] += 1
    try judge(attempt, on: state, generation: trial, generator: &generator, counts: &counts)
  }
  // Guards against a generator change that quietly stops making changes that matter: every case
  // called tightening is called so whenever it is tried and does tighten, and every case listed
  // as widening does widen, which is what lets a wrong classification fail the expectation above.
  #expect(classified.count == 2)
  for name in tighteningCases {
    let count = counts[name, default: Counts()]
    #expect(count.calledTightening == count.tried, "\(name) was not always called tightening")
    #expect(count.lowered > 5, "\(name) never tightened")
  }
  for name in wideningCases {
    #expect(counts[name, default: Counts()].raised > 0, "\(name) never widened")
  }
  // Notes never change a verdict; they are widening by choice, for the person who reads them.
  for action in RuleAction.allCases {
    let notes = counts["notes of \(action)", default: Counts()]
    #expect(notes.tried > 0 && notes.raised == 0 && notes.lowered == 0)
  }
}

/// The oracle for several changes made as one, as an import makes them: for random rules, modes,
/// filter states, connections and times, a batch of new rules an `agent` may make on its own
/// never lets a connection further up deny < ask < allow than before, all of its rules made in one
/// `PolicyState.apply`. Every other batch an agent asks for waits for a person. Checked by hand to
/// fail when the batch `effect` calls a batch tightening once its first rule is a deny rule.
@Test func batchesAnAgentMayMakeNeverLetMoreThrough() throws {
  var generator = SeededGenerator(state: 0x6261_7463_6865_7321)
  let agent = Caller(role: .agent, name: "example-agent")
  var applied = 0
  var proposed = 0
  var lowered = 0
  var proposedWithADeny = 0
  for trial in 0..<6000 {
    let mode = generator.pick(OperationMode.allCases)
    let filter = generator.pick([FilterState.running, .running, .off, .paused(until: start)])
    let rules = (0..<Int.random(in: 0...8, using: &generator)).map { _ in randomRule(&generator) }
    let state = PolicyState(
      rules: rules, filter: filter, mode: mode, activeProfile: generator.pick([nil, "Work"]),
      extensionHealth: .healthy, productVersion: "0.1.0")
    // Mostly deny rules, so that many batches are made and some hold one rule that is not.
    let changes = (0..<Int.random(in: 1...5, using: &generator)).map { _ in
      var definition = randomDefinition(&generator)
      definition.action = generator.pick([.deny, .deny, .deny, .deny, .allow, .ask])
      // `high` rules wait for a person below editor, so few batches hold one.
      definition.priority = generator.pick([.normal, .normal, .normal, .normal, .normal, .high])
      return PolicyChange.addRule(
        NewRule(
          definition: definition, lifetime: randomLifetime(&generator),
          enabled: Int.random(in: 0..<10, using: &generator) > 0))
    }
    // A `high` rule below editor waits for a person whatever it does (see `authorize`).
    let allDeny = changes.allSatisfy { change in
      if case .addRule(let rule) = change {
        rule.definition.action == .deny && rule.definition.priority == .normal
      } else {
        false
      }
    }
    switch authorize(changes, authority: .agent, requester: agent, on: state) {
    case .refuse, .protectedRule:
      Issue.record("an agent was refused \(changes)")
    case .propose:
      #expect(!allDeny, "a batch of deny rules waited for a person")
      proposed += 1
      if changes.contains(where: { change in
        if case .addRule(let rule) = change { rule.definition.action == .deny } else { false }
      }) {
        proposedWithADeny += 1
      }
    case .apply(let authorized):
      #expect(authorized.map(\.change) == changes)
      var after = state
      do {
        _ = try after.apply(
          authorized, by: agent, claiming: nil, at: start, newID: { UUID() })
      } catch {
        // A rule of the batch is there already, or twice in it: nothing changes.
        guard case .alreadyExists = error else { throw error }
        continue
      }
      applied += 1
      let snapshots = [state, after].map {
        PolicySnapshot(
          rules: $0.rules, activeProfile: $0.activeProfile, mode: $0.mode, filter: $0.filter,
          generation: trial)
      }
      var lowers = false
      for connection in connections {
        let now = moment(&generator)
        let before = openness(snapshots[0].evaluate(connection, at: now).verdict)
        let changed = openness(snapshots[1].evaluate(connection, at: now).verdict)
        #expect(
          changed <= before, "\(changes) let \(connection) through more in \(mode), \(filter)")
        lowers = lowers || changed < before
      }
      if lowers { lowered += 1 }
    }
  }
  // The oracle has something to judge: batches made, some of which tighten, and batches that
  // wait although they hold deny rules too.
  #expect(applied > 1000)
  #expect(lowered > 100)
  #expect(proposed > 1000)
  #expect(proposedWithADeny > 500)
}

/// A random change that acts on no rule, against a state in `mode` with `filter`: a move to
/// another mode, a pause, sooner or later than one that is on, or a resume. The changes are made
/// at `start`, so a pause that ends then is over, and a pause or resume of a filter that is off or
/// not paused fails and is not counted.
private func randomSettingTrial(
  _ generator: inout SeededGenerator, mode: OperationMode, filter: FilterState
) -> Trial {
  switch Int.random(in: 0..<3, using: &generator) {
  case 0:
    let target = generator.pick(OperationMode.allCases.filter { $0 != mode })
    return Trial(name: "mode \(mode) to \(target)", change: .setMode(target))
  case 1:
    let minutes = generator.pick([1, 30, 120, PolicyChange.maximumPauseMinutes])
    let from = if case .paused = filter.asOf(start) { "paused" } else { "running" }
    return Trial(name: "pause from \(from)", change: .pauseFilter(minutes: minutes))
  default:
    return Trial(name: "resume", change: .resumeFilter)
  }
}

/// The cases `effect` calls tightening among changes that act on no rule: each move toward
/// silentDeny, along silentDeny < alert < alertOnRisk < silentAllow, and a resume, which ends a
/// pause that allowed everything.
private let tighteningSettingCases = [
  "mode alert to silentDeny", "mode alertOnRisk to silentDeny", "mode alertOnRisk to alert",
  "mode silentAllow to alertOnRisk", "mode silentAllow to alert", "mode silentAllow to silentDeny",
  "resume",
]

/// The cases called widening that the oracle sees let some connection through more: a pause
/// always, even one that ends a pause sooner, since a later one is the same change.
private let wideningSettingCases = [
  "mode silentDeny to alert", "mode silentDeny to alertOnRisk", "mode alert to alertOnRisk",
  "mode alert to silentAllow", "mode alertOnRisk to silentAllow", "mode silentDeny to silentAllow",
  "pause from running", "pause from paused",
]

/// The oracle for changes that act on no rule, under random rules, ask rules included, which
/// follow the mode outside alert, and filter states a pause has or has not ended. A random
/// generator of its own, so the rule trials above keep theirs. Checked by hand to fail when
/// `effect` calls a move from silentDeny to alert, or from alert to silentAllow, or a pause,
/// tightening.
@Test func changesBeyondTheRulesNeverLetMoreThroughWhenTightening() throws {
  var generator = SeededGenerator(state: 0x7365_7474_696E_6773)
  var counts: [String: Counts] = [:]
  for trial in 0..<6000 {
    let mode = generator.pick(OperationMode.allCases)
    let filter = generator.pick([
      FilterState.running, .running, .off, .paused(until: start), .paused(until: start + 3600),
      .paused(until: start + 7200),
    ])
    let activeProfile = generator.pick([nil, "Work"])
    let rules = (0..<Int.random(in: 0...8, using: &generator)).map { _ in randomRule(&generator) }
    let attempt = randomSettingTrial(&generator, mode: mode, filter: filter)
    let state = PolicyState(
      rules: rules, filter: filter, mode: mode, activeProfile: activeProfile,
      extensionHealth: .healthy, productVersion: "0.1.0")
    try judge(attempt, on: state, generation: trial, generator: &generator, counts: &counts)
  }
  for name in tighteningSettingCases {
    let count = counts[name, default: Counts()]
    #expect(count.calledTightening == count.tried, "\(name) was not always called tightening")
    #expect(count.lowered > 5, "\(name) never tightened")
  }
  for name in wideningSettingCases {
    let count = counts[name, default: Counts()]
    #expect(count.calledTightening == 0, "\(name) was called tightening")
    #expect(count.raised > 5, "\(name) never widened")
  }
  #expect(Set(counts.keys) == Set(tighteningSettingCases + wideningSettingCases))
}

/// The oracle for agent access, under random rules, modes and filter states, either way round.
/// Turning it off is called tightening and turning it on widening, and neither moves any verdict
/// either way: the snapshot that decides connections is made from the rules, the mode and the
/// filter alone, so the switch is gated for whom it lets change those, not for what it lets
/// through. A generator of its own, so the trials above keep theirs. Checked by hand to fail when
/// `effect` calls turning it on tightening, or turning it off widening.
@Test func agentAccessChangesNoVerdictAndOnlyOffTightens() throws {
  var generator = SeededGenerator(state: 0x6167_656E_7473_6F6E)
  var counts: [String: Counts] = [:]
  for trial in 0..<2000 {
    let access = generator.pick(AgentAccess.allCases)
    let target: AgentAccess = access == .on ? .off : .on
    let state = PolicyState(
      rules: (0..<Int.random(in: 0...8, using: &generator)).map { _ in randomRule(&generator) },
      filter: generator.pick([FilterState.running, .off, .paused(until: start + 3600)]),
      mode: generator.pick(OperationMode.allCases), agentAccess: access,
      activeProfile: generator.pick([nil, "Work"]), extensionHealth: .healthy,
      productVersion: "0.1.0")
    try judge(
      Trial(name: "agent access \(target)", change: .setAgentAccess(target)), on: state,
      generation: trial, generator: &generator, counts: &counts)
  }
  let off = counts["agent access off", default: Counts()]
  let on = counts["agent access on", default: Counts()]
  #expect(off.tried > 500 && on.tried > 500)
  #expect(off.calledTightening == off.tried)
  #expect(on.calledTightening == 0)
  for count in [off, on] {
    #expect(count.raised == 0 && count.lowered == 0)
  }
}
