import Foundation
import Testing
import TinyBouncerCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)
private let app = CodeID("ABCDE12345/com.example.app")!

private func connection(
  process: ProcessIdentity = ProcessIdentity(codeID: app, path: "/Applications/App"),
  owner: ProcessOwner = .me, host: String? = "api.eu.example.com", address: String? = nil,
  port: UInt16? = 443, protocol: NetworkProtocol = .tcp, direction: Direction = .outgoing
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: process, owner: owner, remoteHostname: host,
    remoteAddress: address.flatMap { InternetAddress($0) }, port: port, protocol: `protocol`,
    direction: direction)
}

private func choice(
  _ verdict: AlertVerdict = .allow, _ server: AlertServer = .thisHost,
  _ port: AlertPort = .thisPort, _ duration: AlertDuration = .always
) -> AlertChoice {
  AlertChoice(verdict: verdict, server: server, port: port, duration: duration)
}

/// Every combination of the choices, against the rule it makes.
@Test func theChoicesMakeTheRuleTheyName() throws {
  let rule = try #require(try choice().rule(for: connection(), at: now))
  #expect(
    rule.definition
      == RuleDefinition(
        process: .codeID(app), owner: .me, remote: .host("api.eu.example.com"),
        ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: .allow,
        priority: .normal))
  #expect(rule.lifetime == .forever)

  let domain = try #require(
    try choice(.deny, .wholeDomain, .anyPort).rule(for: connection(), at: now))
  #expect(domain.definition.remote == .domain("example.com"))
  #expect(domain.definition.ports == .any && domain.definition.action == .deny)

  let any = try #require(try choice(.allow, .anyServer).rule(for: connection(), at: now))
  #expect(any.definition.remote == .any)
  #expect(any.definition.process == .codeID(app), "the program is never widened")
}

@Test func theLifetimeFollowsTheDuration() throws {
  let lifetimes = try [
    AlertDuration.hours(2), .untilQuit, .untilLogout, .always,
  ].map {
    try #require(try choice(.allow, .thisHost, .thisPort, $0).rule(for: connection(), at: now))
      .lifetime
  }
  #expect(
    lifetimes == [
      .until(now.addingTimeInterval(7200)), .untilQuit, .untilLogout, .forever,
    ])
}

/// Once keeps nothing: a snapshot never changes while it decides.
@Test(arguments: [AlertVerdict.allow, .deny])
func onceMakesNoRule(verdict: AlertVerdict) throws {
  #expect(try choice(verdict, .anyServer, .anyPort, .once).rule(for: connection(), at: now) == nil)
}

/// The rule matches the flow it answers, and covers nothing it should not.
@Test func theRuleCoversTheConnectionItAnswers() throws {
  let other = connection(host: "other.example.org")
  for server in AlertServer.allCases {
    let attempt = connection()
    let rule = try #require(try choice(.allow, server).rule(for: attempt, at: now))
    let snapshot = PolicySnapshot(
      rules: [
        Rule(
          id: UUID(), definition: rule.definition, lifetime: rule.lifetime, enabled: true,
          origin: .alert, createdBy: "t", createdAt: now)
      ], activeProfile: nil, mode: .silentDeny, filter: .running, generation: 1)
    #expect(snapshot.evaluate(attempt, at: now).verdict == .allow, "\(server)")
    let covers = snapshot.evaluate(other, at: now).verdict == .allow
    #expect(covers == (server == .anyServer), "\(server)")
  }
}

@Test func theRuleKeepsTheFactsOfTheFlow() throws {
  let unsigned = connection(
    process: ProcessIdentity(codeID: nil, path: "/tmp/tool"), owner: .system, host: nil,
    address: "2001:db8::1", port: 53, protocol: .udp, direction: .incoming)
  let rule = try #require(try choice().rule(for: unsigned, at: now))
  #expect(rule.definition.process == .path("/tmp/tool"))
  #expect(rule.definition.owner == .system)
  #expect(rule.definition.remote == .ip(IPRange("2001:db8::1/128")!))
  #expect(rule.definition.protocol == .udp && rule.definition.direction == .incoming)
  let stranger = connection(owner: .otherUser)
  #expect(try choice().rule(for: stranger, at: now)?.definition.owner == .anyone)
  let ping = connection(port: nil, protocol: .icmp)
  #expect(try choice().rule(for: ping, at: now)?.definition.ports == .any)
}

@Test func anAnswerThatCannotBeMadeIsRefused() {
  let unknown = connection(process: ProcessIdentity(codeID: nil, path: nil))
  #expect(throws: AlertChoiceError.unidentifiedProgram) {
    try choice(.allow, .anyServer, .anyPort).rule(for: unknown, at: now)
  }
  #expect(throws: AlertChoiceError.noDomain) {
    try choice(.allow, .wholeDomain).rule(for: connection(host: nil, address: "192.0.2.1"), at: now)
  }
  #expect(throws: AlertChoiceError.noDomain) {
    try choice(.allow, .wholeDomain).rule(for: connection(host: "com"), at: now)
  }
  #expect(throws: AlertChoiceError.noHost) {
    try choice().rule(for: connection(host: nil), at: now)
  }
  for hours in [0, -1, AlertDuration.maximumHours + 1] {
    #expect(throws: AlertChoiceError.hoursOutOfRange) {
      try choice(.allow, .thisHost, .thisPort, .hours(hours)).rule(for: connection(), at: now)
    }
  }
}

/// Only an allow that is broad in reach needs the person; how long it lasts does not matter.
@Test(arguments: [
  (AlertVerdict.deny, AlertServer.anyServer, AlertPort.anyPort, AlertDuration.always, false),
  (.allow, .thisHost, .thisPort, .once, false),
  (.allow, .thisHost, .thisPort, .hours(1), false),
  (.allow, .thisHost, .thisPort, .hours(24), false),
  (.allow, .thisHost, .thisPort, .hours(25), false),
  (.allow, .thisHost, .thisPort, .untilQuit, false),
  (.allow, .thisHost, .thisPort, .untilLogout, false),
  (.allow, .thisHost, .thisPort, .always, false),
  (.allow, .wholeDomain, .thisPort, .always, true),
  (.allow, .anyServer, .anyPort, .always, true),
  (.deny, .wholeDomain, .anyPort, .once, false),
  (.allow, .wholeDomain, .thisPort, .once, true),
  (.allow, .anyServer, .thisPort, .hours(1), true),
  (.allow, .thisHost, .anyPort, .hours(1), true),
])
func presenceIsNeededForBroadAllows(
  verdict: AlertVerdict, server: AlertServer, port: AlertPort, duration: AlertDuration,
  needed: Bool
) {
  #expect(choice(verdict, server, port, duration).needsPresence == needed)
}

@Test(arguments: [
  ("www.example.com", "example.com"), ("example.com", "example.com"),
  ("A.B.Example.COM.", "example.com"), ("a.b.example.co.uk", "example.co.uk"),
  ("www.example.com.au", "example.com.au"), ("shop.example.ne.jp", "example.ne.jp"),
  ("me.github.io", "me.github.io"), ("x.y.me.github.io", "me.github.io"),
  ("app.herokuapp.com", "app.herokuapp.com"), ("a.b.example.de", "example.de"),
  ("xn--bcher-kva.example", "xn--bcher-kva.example"),
])
func theRegistrableDomain(host: String, domain: String) {
  #expect(RegistrableDomain.of(hostname: host)?.text == domain)
}

@Test(arguments: ["", "com", "co.uk", "github.io", "192.0.2.1", "::1", "a..b.com", "*.example.com"])
func noRegistrableDomain(host: String) {
  #expect(RegistrableDomain.of(hostname: host) == nil)
}

@Test func theChoiceCodesStrictly() throws {
  let value = choice(.deny, .wholeDomain, .anyPort, .hours(3))
  let json = try JSONEncoder().encode(value)
  #expect(try JSONDecoder().decode(AlertChoice.self, from: json) == value)
  for duration in [AlertDuration.once, .untilQuit, .untilLogout, .always] {
    let one = choice(.allow, .thisHost, .thisPort, duration)
    #expect(try JSONDecoder().decode(AlertChoice.self, from: JSONEncoder().encode(one)) == one)
  }
  let bad = [
    #"{"verdict":"allow","server":"thisHost","port":"thisPort"}"#,
    #"{"verdict":"allow","server":"thisHost","port":"thisPort","duration":"once","x":1}"#,
    #"{"verdict":"allow","server":"thisHost","port":"thisPort","duration":{"hours":0}}"#,
    #"{"verdict":"allow","server":"thisHost","port":"thisPort","duration":{"hours":721}}"#,
    #"{"verdict":"allow","server":"thisHost","port":"thisPort","duration":"forever"}"#,
    #"{"verdict":"maybe","server":"thisHost","port":"thisPort","duration":"once"}"#,
  ]
  for text in bad {
    #expect(throws: DecodingError.self) {
      try JSONDecoder().decode(AlertChoice.self, from: Data(text.utf8))
    }
  }
}
