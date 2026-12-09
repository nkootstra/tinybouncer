import Testing
import TinyBouncerCore

struct MatchCase: Sendable, CustomTestStringConvertible {
  let name: String
  let rule: Rule
  let connection: ConnectionAttempt
  let matches: Bool

  init(_ name: String, _ rule: Rule, _ connection: ConnectionAttempt, matches: Bool) {
    self.name = name
    self.rule = rule
    self.connection = connection
    self.matches = matches
  }

  var testDescription: String { name }
}

private let helper = ProcessIdentity(codeID: helperCodeID, path: "/usr/libexec/example-helper")

@Test(arguments: [
  MatchCase(
    "domain covers itself", rule(remote: .domain("example.com")),
    connection(host: "example.com"), matches: true),
  MatchCase(
    "domain covers a subdomain", rule(remote: .domain("example.com")),
    connection(host: "a.b.example.com"), matches: true),
  MatchCase(
    "domain is matched by whole labels", rule(remote: .domain("example.com")),
    connection(host: "notexample.com"), matches: false),
  MatchCase(
    "domain does not cover its parent", rule(remote: .domain("a.example.com")),
    connection(host: "example.com"), matches: false),
  MatchCase(
    "domain ignores case and trailing dots", rule(remote: .domain("Example.COM.")),
    connection(host: "WWW.example.com."), matches: true),
  MatchCase(
    "domain needs a hostname", rule(remote: .domain("example.com")),
    connection(ip: "192.0.2.1"), matches: false),
  MatchCase(
    "empty domain covers nothing", rule(remote: .domain("")),
    connection(host: "example.com"), matches: false),
  MatchCase(
    "host ignores case and a trailing dot", rule(remote: .host("api.example.com")),
    connection(host: "API.Example.com."), matches: true),
  MatchCase(
    "host does not cover subdomains", rule(remote: .host("example.com")),
    connection(host: "api.example.com"), matches: false),
  MatchCase(
    "IP range covers its last address", rule(remote: ipRange("192.0.2.0/24")),
    connection(ip: "192.0.2.255"), matches: true),
  MatchCase(
    "IP range stops at its boundary", rule(remote: ipRange("192.0.2.0/24")),
    connection(ip: "192.0.3.0"), matches: false),
  MatchCase(
    "IPv6 range covers its last address", rule(remote: ipRange("2001:db8::/48")),
    connection(ip: "2001:db8:0:ffff:ffff:ffff:ffff:ffff"), matches: true),
  MatchCase(
    "IPv6 range stops at its boundary", rule(remote: ipRange("2001:db8::/48")),
    connection(ip: "2001:db8:1::"), matches: false),
  MatchCase(
    "IPv4 range covers an IPv4-mapped IPv6 address", rule(remote: ipRange("192.0.2.0/24")),
    connection(ip: "::ffff:192.0.2.9"), matches: true),
  MatchCase(
    "IPv4-mapped IPv6 range covers the mapped address", rule(remote: ipRange("::ffff:0:0/96")),
    connection(ip: "::ffff:192.0.2.9"), matches: true),
  MatchCase(
    "IP range needs an address", rule(remote: ipRange("0.0.0.0/0")),
    connection(host: "example.com"), matches: false),
  MatchCase(
    "any remote covers a connection with neither hostname nor address", rule(remote: .any),
    connection(), matches: true),
])
func remoteMatching(_ test: MatchCase) {
  #expect(test.rule.matches(test.connection) == test.matches)
}

@Test(arguments: [
  ("10.0.0.0", true), ("10.255.255.255", true), ("9.255.255.255", false), ("11.0.0.0", false),
  ("172.15.255.255", false), ("172.16.0.0", true), ("172.31.255.255", true),
  ("172.32.0.0", false), ("192.168.0.0", true), ("192.168.255.255", true),
  ("192.167.255.255", false), ("192.169.0.0", false), ("169.254.0.1", true),
  ("169.255.0.0", false), ("127.0.0.1", true), ("127.255.255.255", true), ("128.0.0.0", false),
  ("100.64.0.1", false), ("224.0.0.251", true), ("224.0.1.0", false),
  ("255.255.255.255", true), ("8.8.8.8", false), ("::1", true), ("::2", false),
  ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false), ("fc00::", true),
  ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true), ("fe00::", false),
  ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false), ("fe80::1", true),
  ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true), ("fec0::", false), ("ff02::fb", true),
  ("ff05::fb", false), ("2001:db8::1", false), ("::ffff:192.168.1.1", true),
  ("::ffff:8.8.8.8", false),
])
func localNetworkMatching(address: String, isLocal: Bool) {
  #expect(rule(remote: .localNetwork).matches(connection(ip: address)) == isLocal)
}

@Test(arguments: [
  MatchCase(
    "port range includes its lower bound", rule(ports: ports(PortRange(8000, through: 8100)!)),
    connection(port: 8000), matches: true),
  MatchCase(
    "port range includes its upper bound", rule(ports: ports(PortRange(8000, through: 8100)!)),
    connection(port: 8100), matches: true),
  MatchCase(
    "port range excludes the port below", rule(ports: ports(PortRange(8000, through: 8100)!)),
    connection(port: 7999), matches: false),
  MatchCase(
    "port range excludes the port above", rule(ports: ports(PortRange(8000, through: 8100)!)),
    connection(port: 8101), matches: false),
  MatchCase(
    "any of several ports", rule(ports: ports(PortRange(80), PortRange(443))),
    connection(port: 443), matches: true),
  MatchCase(
    "specific ports need a port", rule(ports: ports(PortRange(0, through: 65535)!)),
    connection(port: nil, protocol: .icmp), matches: false),
  MatchCase(
    "any port covers ICMP", rule(ports: .any), connection(port: nil, protocol: .icmp),
    matches: true),
  MatchCase(
    "protocol must agree", rule(protocol: .udp), connection(protocol: .tcp), matches: false),
  MatchCase(
    "direction must agree", rule(direction: .incoming), connection(direction: .outgoing),
    matches: false),
  MatchCase(
    "both directions cover incoming", rule(direction: .both), connection(direction: .incoming),
    matches: true),
  MatchCase(
    "owner must agree", rule(owner: .system), connection(owner: .me), matches: false),
  MatchCase(
    "me does not cover another user", rule(owner: .me), connection(owner: .otherUser),
    matches: false),
  MatchCase(
    "anyone covers another user", rule(owner: .anyone), connection(owner: .otherUser),
    matches: true),
  MatchCase(
    "code ID must agree", rule(process: .codeID(helperCodeID)), connection(), matches: false),
  MatchCase(
    "code ID needs a signed process", rule(process: .codeID(browserCodeID)),
    connection(codeID: nil), matches: false),
  MatchCase(
    "path covers an unsigned process", rule(process: .path(browserPath)),
    connection(codeID: nil), matches: true),
  MatchCase(
    "via needs the helper", rule(process: .codeID(browserCodeID), via: .codeID(helperCodeID)),
    connection(), matches: false),
  MatchCase(
    "via covers the app acting through the helper",
    rule(process: .codeID(browserCodeID), via: .codeID(helperCodeID)),
    connection(via: helper), matches: true),
  MatchCase(
    "via any needs some helper", rule(via: .any), connection(), matches: false),
  MatchCase(
    "a rule without via also covers the app acting through a helper",
    rule(process: .codeID(browserCodeID)), connection(via: helper), matches: true),
])
func criteriaMatching(_ test: MatchCase) {
  #expect(test.rule.matches(test.connection) == test.matches)
}
