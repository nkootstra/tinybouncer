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

private let browserCodeID = "ABCDE12345/com.example.browser"
private let helper = ProcessIdentity(
  codeID: "ABCDE12345/com.example.helper", path: "/usr/libexec/example-helper")

/// Small pools, so that new rules often compete with the rules already there.
private let remotes: [RemoteMatch] = [
  .any, .localNetwork, .host("api.example.com"), .domain("example.com"),
  .ip(IPRange("192.0.2.0/24")!), .ip(IPRange("10.0.0.0/8")!),
]
private let portSets: [PortMatch] = [.any, .only([PortRange(443)]), .only([PortRange(80)])]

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
}

private let start = Date(timeIntervalSince1970: 1_790_000_000)

/// A few whole hours apart, so a time often falls exactly on an expiry or the end of a pause.
private func moment(_ generator: inout SeededGenerator) -> Date {
  start + TimeInterval(Int.random(in: -1...1, using: &generator) * 3600)
}

private func randomDefinition(_ generator: inout SeededGenerator) -> RuleDefinition {
  RuleDefinition(
    process: generator.pick([.any, .codeID(browserCodeID)]),
    via: generator.pick([nil, nil, .codeID("ABCDE12345/com.example.helper")]),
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

/// The oracle for `effect`: for random rules, modes, filter states, connections and times, a
/// change the gate calls tightening never lets a connection further up deny < ask < allow than
/// before. The change is made through `authorize` and `PolicyState.apply`, the only way a change
/// reaches the rules. Checked by hand to fail when `effect` calls adding an allow rule tightening.
@Test func tighteningChangesNeverLetMoreThrough() throws {
  var generator = SeededGenerator(state: 0x6761_7465_6F72_6163)
  var classified: [ChangeEffect: Int] = [:]
  var tightened = 0
  var widened = 0
  let trials = 2000
  for trial in 0..<trials {
    let mode = generator.pick(OperationMode.allCases)
    let filter = generator.pick([FilterState.running, .running, .off, .paused(until: start)])
    let activeProfile = generator.pick([nil, "Work"])
    let state = PolicyState(
      rules: (0..<Int.random(in: 0...8, using: &generator)).map { _ in randomRule(&generator) },
      filter: filter, mode: mode, activeProfile: activeProfile, extensionHealth: .healthy,
      productVersion: "0.1.0")
    let change = PolicyChange.addRule(
      NewRule(
        definition: randomDefinition(&generator), lifetime: randomLifetime(&generator),
        enabled: Int.random(in: 0..<10, using: &generator) > 0))
    let classification = effect(of: change, on: state)
    classified[classification, default: 0] += 1

    guard
      case .apply(let authorized) = authorize(
        change, authority: .admin, requester: Caller(role: .admin, name: "test"), on: state)
    else {
      Issue.record("admin could not make \(change)")
      continue
    }
    var after = state
    do {
      _ = try after.apply([authorized], at: start, newID: { UUID() })
    } catch {
      // A rule with the same definition is there already, so nothing changes.
      guard case .alreadyExists = error else { throw error }
      continue
    }
    let snapshots = [state, after].map {
      PolicySnapshot(
        rules: $0.rules, activeProfile: activeProfile, mode: mode, filter: filter,
        generation: trial)
    }
    for connection in connections {
      let now = moment(&generator)
      let before = openness(snapshots[0].evaluate(connection, at: now).verdict)
      let changed = openness(snapshots[1].evaluate(connection, at: now).verdict)
      if classification == .tightening {
        #expect(
          changed <= before, "\(change) let \(connection) through more in \(mode), \(filter)")
        if changed < before { tightened += 1 }
      } else if changed > before {
        widened += 1
      }
    }
  }
  // Guards against a generator change that quietly stops making changes that matter: both
  // classifications occur, tightening changes do tighten, and widening ones do widen, which is
  // what lets a wrong classification fail the expectation above.
  #expect(classified.values.allSatisfy { $0 > trials / 10 })
  #expect(classified.count == 2)
  #expect(tightened > trials / 20)
  #expect(widened > trials / 20)
}
