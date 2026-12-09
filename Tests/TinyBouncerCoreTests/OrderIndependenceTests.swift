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

private let helper = ProcessIdentity(codeID: helperCodeID, path: "/usr/libexec/example-helper")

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
    enabled: Int.random(in: 0..<10, using: &generator) > 0,
    approved: Int.random(in: 0..<10, using: &generator) > 0)
}

@Test func decisionDoesNotDependOnRuleOrder() {
  var generator = SeededGenerator(state: 0x7469_6E79_626F_756E)
  var contested = 0
  let trials = 500
  for _ in 0..<trials {
    let rules = (0..<Int.random(in: 0...10, using: &generator)).map { _ in
      randomRule(&generator)
    }
    let attempt = connections.randomElement(using: &generator)!
    let decision = Decision(for: attempt, among: rules)
    if case .won = decision { contested += 1 }
    for _ in 0..<5 {
      let shuffled = rules.shuffled(using: &generator)
      #expect(Decision(for: attempt, among: shuffled) == decision)
    }
  }
  // Guards against a generator change that quietly stops producing competing matches.
  #expect(contested > trials / 3)
}
