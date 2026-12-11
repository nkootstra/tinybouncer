import Foundation
import Testing
import TinyBouncerCore

private let now = Date(timeIntervalSince1970: 1_790_000_000.75)
private let inAnHour = Date(timeIntervalSince1970: 1_790_003_600)

private func narrow(_ change: (inout RuleDefinition) -> Void = { _ in }) -> RuleDefinition {
  var definition = RuleDefinition(
    process: .codeID(browserCodeID), owner: .me, remote: .host("api.example.com"),
    ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: .allow,
    priority: .normal)
  change(&definition)
  return definition
}

private struct ShapeCase: Sendable, CustomTestStringConvertible {
  let name: String
  let definition: RuleDefinition
  let isNarrow: Bool

  init(_ name: String, _ definition: RuleDefinition, _ isNarrow: Bool) {
    self.name = name
    self.definition = definition
    self.isNarrow = isNarrow
  }

  var testDescription: String { name }
}

/// Each field in turn: what is narrow, and the nearest thing that is not. Checked by hand to fail
/// when any single guard is removed.
@Test(arguments: [
  ShapeCase("the narrow rule", narrow(), true),
  ShapeCase("udp", narrow { $0.protocol = .udp }, true),
  ShapeCase("owner system", narrow { $0.owner = .system }, true),
  ShapeCase("one address", narrow { $0.remote = .ip(IPRange("192.0.2.7")!) }, true),
  ShapeCase("one IPv6 address", narrow { $0.remote = .ip(IPRange("2001:db8::7")!) }, true),
  ShapeCase(
    "a port given as a range of one", narrow { $0.ports = .only([PortRange(80, through: 80)!]) },
    true),
  ShapeCase("deny", narrow { $0.action = .deny }, false),
  ShapeCase("ask", narrow { $0.action = .ask }, false),
  ShapeCase("high priority", narrow { $0.priority = .high }, false),
  ShapeCase("any program", narrow { $0.process = .any }, false),
  ShapeCase("a path", narrow { $0.process = .path("/usr/bin/curl") }, false),
  ShapeCase("a helper", narrow { $0.via = .codeID(helperCodeID) }, false),
  ShapeCase("anyone's processes", narrow { $0.owner = .anyone }, false),
  ShapeCase("incoming", narrow { $0.direction = .incoming }, false),
  ShapeCase("both directions", narrow { $0.direction = .both }, false),
  ShapeCase("any remote", narrow { $0.remote = .any }, false),
  ShapeCase("local network", narrow { $0.remote = .localNetwork }, false),
  ShapeCase("a domain", narrow { $0.remote = .domain("example.com") }, false),
  ShapeCase("a /24", narrow { $0.remote = .ip(IPRange("192.0.2.0/24")!) }, false),
  ShapeCase("a /31", narrow { $0.remote = .ip(IPRange("192.0.2.6/31")!) }, false),
  ShapeCase("an IPv6 /127", narrow { $0.remote = .ip(IPRange("2001:db8::6/127")!) }, false),
  ShapeCase("any port", narrow { $0.ports = .any }, false),
  ShapeCase("two ports", narrow { $0.ports = .only([PortRange(80), PortRange(443)]) }, false),
  ShapeCase("a port range", narrow { $0.ports = .only([PortRange(8000, through: 8100)!]) }, false),
  ShapeCase("no port at all", narrow { $0.ports = .only([]) }, false),
  ShapeCase("any protocol", narrow { $0.protocol = .any }, false),
  ShapeCase("icmp", narrow { $0.protocol = .icmp }, false),
])
private func shape(_ test: ShapeCase) {
  #expect(test.definition.isNarrowAllow(lifetime: .until(inAnHour), at: now) == test.isNarrow)
}

private struct LifetimeCase: Sendable, CustomTestStringConvertible {
  let name: String
  let lifetime: RuleLifetime
  let isNarrow: Bool

  init(_ name: String, _ lifetime: RuleLifetime, _ isNarrow: Bool) {
    self.name = name
    self.lifetime = lifetime
    self.isNarrow = isNarrow
  }

  var testDescription: String { name }
}

/// The lifetime is judged against the clock the caller passes, in whole seconds as stored.
@Test(arguments: [
  LifetimeCase("exactly an hour", .until(now.addingTimeInterval(3600)), true),
  LifetimeCase(
    "an hour with the fraction the rule drops", .until(now.addingTimeInterval(3600.2)), true),
  LifetimeCase("an hour and a second", .until(now.addingTimeInterval(3601)), false),
  LifetimeCase("a minute", .until(now.addingTimeInterval(60)), true),
  LifetimeCase("the next second", .until(now.addingTimeInterval(1)), true),
  LifetimeCase("now", .until(now), false),
  LifetimeCase("a second ago", .until(now.addingTimeInterval(-1)), false),
  LifetimeCase("forever", .forever, false),
  LifetimeCase("until the app quits", .untilQuit, false),
  LifetimeCase("until logout", .untilLogout, false),
])
private func lifetime(_ test: LifetimeCase) {
  #expect(narrow().isNarrowAllow(lifetime: test.lifetime, at: now) == test.isNarrow)
}

@Test func theClockIsTheOneItIsGiven() {
  let later = now.addingTimeInterval(7200)
  #expect(!narrow().isNarrowAllow(lifetime: .until(inAnHour), at: later))
  #expect(narrow().isNarrowAllow(lifetime: .until(later.addingTimeInterval(3600)), at: later))
}

private struct CoverCase: Sendable, CustomTestStringConvertible {
  let name: String
  let other: RuleDefinition
  let mayCover: Bool

  init(_ name: String, _ other: RuleDefinition, _ mayCover: Bool) {
    self.name = name
    self.other = other
    self.mayCover = mayCover
  }

  var testDescription: String { name }
}

private func other(_ change: (inout RuleDefinition) -> Void) -> RuleDefinition {
  var definition = RuleDefinition(
    process: .any, owner: .anyone, remote: .any, ports: .any, protocol: .any, direction: .both,
    action: .deny, priority: .normal)
  change(&definition)
  return definition
}

/// What a deny or ask rule must be to leave a narrow allow alone: provably disjoint from it on one
/// criterion. Where the rule asks about something the allow does not pin down, it may cover it.
/// Each row is the narrow allow of `narrow()` (the browser reaching `api.example.com:443` over
/// tcp, outgoing, as `me`) against another rule.
@Test(arguments: [
  CoverCase("everything", other { _ in }, true),
  CoverCase("a domain above the host", other { $0.remote = .domain("example.com") }, true),
  CoverCase("the same host", other { $0.remote = .host("API.example.com.") }, true),
  CoverCase("another host", other { $0.remote = .host("other.example.com") }, false),
  CoverCase("a domain beside it", other { $0.remote = .domain("example.net") }, false),
  CoverCase("a domain below the host", other { $0.remote = .domain("v2.api.example.com") }, false),
  CoverCase(
    "an address, which the host may resolve to",
    other { $0.remote = .ip(IPRange("192.0.2.0/24")!) }, true),
  CoverCase("the local network", other { $0.remote = .localNetwork }, true),
  CoverCase("a path", other { $0.process = .path("/usr/bin/curl") }, true),
  CoverCase("a helper", other { $0.via = .codeID(helperCodeID) }, true),
  CoverCase("the same program", other { $0.process = .codeID(browserCodeID) }, true),
  CoverCase("another program", other { $0.process = .codeID(helperCodeID) }, false),
  CoverCase("another owner", other { $0.owner = .system }, false),
  CoverCase("incoming", other { $0.direction = .incoming }, false),
  CoverCase("outgoing", other { $0.direction = .outgoing }, true),
  CoverCase("another protocol", other { $0.protocol = .udp }, false),
  CoverCase("icmp", other { $0.protocol = .icmp }, false),
  CoverCase(
    "a port range around it", other { $0.ports = .only([PortRange(400, through: 500)!]) }, true),
  CoverCase("another port", other { $0.ports = .only([PortRange(80)]) }, false),
])
private func aRuleThatMayCoverIt(_ test: CoverCase) {
  #expect(test.other.mayCover(narrowAllow: narrow()) == test.mayCover)
}

/// Against a narrow allow that names an address, a rule about names may cover it too, and a range
/// that holds the address does; one beside it does not. An address of the other family may be
/// the same host in its mapped form.
@Test func anAddressAllowAgainstNamesAndRanges() {
  let allow = narrow { $0.remote = .ip(IPRange("192.0.2.7")!) }
  #expect(other { $0.remote = .domain("example.com") }.mayCover(narrowAllow: allow))
  #expect(other { $0.remote = .host("api.example.com") }.mayCover(narrowAllow: allow))
  #expect(other { $0.remote = .ip(IPRange("192.0.2.0/24")!) }.mayCover(narrowAllow: allow))
  #expect(!other { $0.remote = .ip(IPRange("198.51.100.0/24")!) }.mayCover(narrowAllow: allow))
  #expect(other { $0.remote = .ip(IPRange("::ffff:192.0.2.0/120")!) }.mayCover(narrowAllow: allow))
}
