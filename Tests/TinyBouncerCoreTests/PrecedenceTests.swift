import Foundation
import Testing
import TinyBouncerCore

struct PrecedenceCase: Sendable, CustomTestStringConvertible {
  let name: String
  let rules: [Rule]
  let connection: ConnectionAttempt
  let expected: Decision

  /// `winner` and `runnerUp` index into `rules`; no winner means no rule matched.
  init(
    _ name: String, _ rules: [Rule], _ connection: ConnectionAttempt = target,
    winner: Int?, runnerUp: Int? = nil, step: PrecedenceStep? = nil
  ) {
    self.name = name
    self.rules = rules
    self.connection = connection
    switch (winner, runnerUp, step) {
    case (let winner?, let runnerUp?, let step?):
      expected = .won(rules[winner], runnerUp: rules[runnerUp], decidedBy: step)
    case (let winner?, nil, nil):
      expected = .onlyMatch(rules[winner])
    default:
      expected = .noMatch
    }
  }

  var testDescription: String { name }
}

private let helper = ProcessIdentity(codeID: helperCodeID, path: "/usr/libexec/example-helper")
/// The browser, acting through a helper, connecting to api.example.com at 192.0.2.7:443.
private let target = connection(host: "api.example.com", ip: "192.0.2.7", via: helper)
private let localPrinter = connection(host: "printer.example.com", ip: "192.168.1.20", via: helper)
private let lowID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
private let highID = UUID(uuidString: "00000000-0000-0000-0000-000000000002")!

/// A rule that is as specific as possible on every step, so a rule beating it on an earlier step
/// proves that step outranks all later ones.
private func strong(
  priority: RulePriority = .normal,
  remote: RemoteMatch = ipRange("192.0.2.7"),
  ports: PortMatch = ports(PortRange(443)),
  protocol: ProtocolMatch = .tcp,
  process: ProcessMatch = .codeID(browserCodeID),
  via: ProcessMatch? = .codeID(helperCodeID),
  owner: OwnerMatch = .me,
  direction: DirectionMatch = .outgoing,
  action: RuleAction = .deny
) -> Rule {
  rule(
    id: lowID, process: process, via: via, owner: owner, remote: remote, ports: ports,
    protocol: `protocol`, direction: direction, action: action, priority: priority)
}

/// A rule that is as broad as possible on every step and loses the final id tie-break.
private func weak(
  priority: RulePriority = .normal,
  remote: RemoteMatch = .any,
  ports: PortMatch = .any,
  protocol: ProtocolMatch = .any,
  process: ProcessMatch = .any,
  via: ProcessMatch? = nil,
  owner: OwnerMatch = .anyone,
  direction: DirectionMatch = .both,
  action: RuleAction = .ask
) -> Rule {
  rule(
    id: highID, process: process, via: via, owner: owner, remote: remote, ports: ports,
    protocol: `protocol`, direction: direction, action: action, priority: priority)
}

private let specific = (
  remote: ipRange("192.0.2.0/24"), ports: ports(PortRange(443)), protocol: ProtocolMatch.tcp,
  process: ProcessMatch.codeID(browserCodeID), via: ProcessMatch.codeID(helperCodeID),
  owner: OwnerMatch.me, direction: DirectionMatch.outgoing
)

@Test(arguments: [
  PrecedenceCase(
    "1. high priority beats a more specific normal rule",
    [weak(priority: .high), strong()], winner: 0, runnerUp: 1, step: .priority),
  PrecedenceCase(
    "2. an IP range beats an exact host",
    [weak(remote: ipRange("0.0.0.0/0")), strong(remote: .host("api.example.com"))],
    winner: 0, runnerUp: 1, step: .remoteKind),
  PrecedenceCase(
    "2. an exact host beats a domain",
    [weak(remote: .host("api.example.com")), strong(remote: .domain("api.example.com"))],
    winner: 0, runnerUp: 1, step: .remoteKind),
  PrecedenceCase(
    "2. a domain beats the local network",
    [weak(remote: .domain("example.com")), strong(remote: .localNetwork)], localPrinter,
    winner: 0, runnerUp: 1, step: .remoteKind),
  PrecedenceCase(
    "2. the local network beats any remote",
    [weak(remote: .localNetwork), strong(remote: .any)], localPrinter,
    winner: 0, runnerUp: 1, step: .remoteKind),
  PrecedenceCase(
    "3. a smaller IP range beats a larger one",
    [weak(remote: ipRange("192.0.2.0/24")), strong(remote: ipRange("192.0.0.0/16"))],
    winner: 0, runnerUp: 1, step: .remoteSpecificity),
  PrecedenceCase(
    "3. a domain with more labels beats its parent",
    [weak(remote: .domain("api.example.com")), strong(remote: .domain("example.com"))],
    winner: 0, runnerUp: 1, step: .remoteSpecificity),
  PrecedenceCase(
    "4. specific ports beat any port",
    [
      weak(remote: specific.remote, ports: ports(PortRange(1, through: 1024)!)),
      strong(remote: specific.remote, ports: .any),
    ],
    winner: 0, runnerUp: 1, step: .portCount),
  PrecedenceCase(
    "4. one port beats two",
    [
      weak(remote: specific.remote, ports: ports(PortRange(443))),
      strong(remote: specific.remote, ports: ports(PortRange(80), PortRange(443))),
    ],
    winner: 0, runnerUp: 1, step: .portCount),
  PrecedenceCase(
    "5. a specific protocol beats any",
    [
      weak(remote: specific.remote, ports: specific.ports, protocol: .tcp),
      strong(remote: specific.remote, protocol: .any),
    ],
    winner: 0, runnerUp: 1, step: .protocol),
  PrecedenceCase(
    "6. a specific process beats any process",
    [
      weak(
        remote: specific.remote, ports: specific.ports, protocol: .tcp, process: .path(browserPath)),
      strong(remote: specific.remote, process: .any),
    ],
    winner: 0, runnerUp: 1, step: .process),
  PrecedenceCase(
    "7. a rule with a via process beats one without",
    [
      weak(
        remote: specific.remote, ports: specific.ports, protocol: .tcp, process: specific.process,
        via: .any),
      strong(remote: specific.remote, via: nil),
    ],
    winner: 0, runnerUp: 1, step: .via),
  PrecedenceCase(
    "8. a specific owner beats anyone",
    [
      weak(
        remote: specific.remote, ports: specific.ports, protocol: .tcp, process: specific.process,
        via: specific.via, owner: .me),
      strong(remote: specific.remote, owner: .anyone),
    ],
    winner: 0, runnerUp: 1, step: .owner),
  PrecedenceCase(
    "9. one direction beats both",
    [
      weak(
        remote: specific.remote, ports: specific.ports, protocol: .tcp, process: specific.process,
        via: specific.via, owner: .me, direction: .outgoing),
      strong(remote: specific.remote, direction: .both),
    ],
    winner: 0, runnerUp: 1, step: .direction),
  PrecedenceCase(
    "10. deny beats allow at equal specificity",
    [weak(action: .deny), weak(action: .allow).with(id: lowID)],
    winner: 0, runnerUp: 1, step: .denyWins),
  PrecedenceCase(
    "10. deny beats ask at equal specificity",
    [weak(action: .deny), weak(action: .ask).with(id: lowID)],
    winner: 0, runnerUp: 1, step: .denyWins),
  PrecedenceCase(
    "11. allow beats ask at equal specificity",
    [weak(action: .allow), weak(action: .ask).with(id: lowID)],
    winner: 0, runnerUp: 1, step: .askLoses),
  PrecedenceCase(
    "the lower id breaks a full tie",
    [
      weak(action: .allow),
      strong(
        remote: .any, ports: .any,
        protocol: .any, process: .any, via: nil, owner: .anyone, direction: .both, action: .allow),
    ],
    winner: 1, runnerUp: 0, step: .ruleID),
  PrecedenceCase(
    "the runner-up is the second best, not the last rule compared",
    [
      strong(),
      weak(
        priority: .high, remote: specific.remote, ports: specific.ports,
        protocol: .tcp, process: specific.process, via: specific.via, owner: .me, direction: .both),
      weak(
        priority: .high, remote: specific.remote, ports: specific.ports, protocol: .tcp,
        process: specific.process, via: specific.via, owner: .me, direction: .outgoing),
    ],
    winner: 2, runnerUp: 1, step: .direction),
  PrecedenceCase(
    "a rule that does not match takes no part",
    [strong(priority: .high, protocol: .udp), weak()], winner: 1),
  PrecedenceCase(
    "a disabled rule takes no part",
    [strong(priority: .high).with(enabled: false), weak()], winner: 1),
  PrecedenceCase(
    "an unapproved rule takes no part",
    [strong(priority: .high).with(approved: false), weak()], winner: 1),
  PrecedenceCase(
    "no rule matched", [strong(direction: .incoming), weak().with(enabled: false)],
    winner: nil),
  PrecedenceCase("no rules at all", [], winner: nil),
])
func precedence(_ test: PrecedenceCase) {
  #expect(Decision(for: test.connection, among: test.rules) == test.expected)
}

extension Rule {
  fileprivate func with(id: UUID? = nil, enabled: Bool? = nil, approved: Bool? = nil) -> Rule {
    var copy = self
    copy.id = id ?? copy.id
    copy.enabled = enabled ?? copy.enabled
    copy.approved = approved ?? copy.approved
    return copy
  }
}
