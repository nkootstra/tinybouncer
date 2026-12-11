import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let now = Date(timeIntervalSince1970: 1_790_000_000)

/// Silent deny, so a flow no rule covers is denied and one a built-in rule covers is allowed.
private let snapshot = PolicySnapshot(
  rules: BuiltInRules.shipped.rules, activeProfile: nil, mode: .silentDeny, filter: .running,
  generation: 1)

private func apple(_ signingID: String) -> ProcessIdentity {
  ProcessIdentity(codeID: CodeID(platformSigningID: signingID), path: nil)
}

private func flow(
  _ program: ProcessIdentity, to address: String? = nil, port: UInt16?,
  protocol: NetworkProtocol, direction: Direction = .outgoing
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: program, owner: .system, remoteAddress: address.flatMap(InternetAddress.init),
    port: port, protocol: `protocol`, direction: direction)
}

private let someApp = ProcessIdentity(
  codeID: CodeID("ABCDE12345/com.example.app"), path: "/Applications/Example.app/Example")
private let unsigned = ProcessIdentity(codeID: nil, path: "/opt/homebrew/bin/tool")

private struct Kind: Sendable, CustomTestStringConvertible {
  let id: UUID
  let name: String
  let connections: [ConnectionAttempt]
  var testDescription: String { name }
}

private let kinds: [Kind] = [
  Kind(
    id: BuiltInID.dnsUDP, name: "dns.udp",
    connections: [
      flow(someApp, to: "9.9.9.9", port: 53, protocol: .udp),
      flow(unsigned, to: "192.168.1.1", port: 53, protocol: .udp),
    ]),
  Kind(
    id: BuiltInID.dnsTCP, name: "dns.tcp",
    connections: [flow(someApp, to: "9.9.9.9", port: 53, protocol: .tcp)]),
  Kind(
    id: BuiltInID.dhcp, name: "dhcp",
    connections: [
      flow(
        apple("com.apple.bootpd"), to: "192.168.1.1", port: 68, protocol: .udp,
        direction: .incoming),
      flow(apple("com.apple.bootpd"), to: "255.255.255.255", port: 67, protocol: .udp),
    ]),
  Kind(
    id: BuiltInID.loopbackIPv4, name: "loopback.ipv4",
    connections: [
      flow(someApp, to: "127.0.0.1", port: 3000, protocol: .tcp),
      flow(unsigned, to: "127.5.6.7", port: 9, protocol: .udp, direction: .incoming),
    ]),
  Kind(
    id: BuiltInID.loopbackIPv6, name: "loopback.ipv6",
    connections: [flow(someApp, to: "::1", port: 3000, protocol: .tcp)]),
  Kind(
    id: BuiltInID.bonjourIPv4, name: "bonjour.ipv4",
    connections: [
      flow(apple("com.apple.mDNSResponder"), to: "224.0.0.251", port: 5353, protocol: .udp)
    ]),
  Kind(
    id: BuiltInID.bonjourIPv6, name: "bonjour.ipv6",
    connections: [
      flow(apple("com.apple.mDNSResponder"), to: "ff02::fb", port: 5353, protocol: .udp)
    ]),
  Kind(
    id: BuiltInID.time, name: "time",
    connections: [flow(apple("com.apple.timed"), to: "17.253.4.125", port: 123, protocol: .udp)]),
  Kind(
    id: BuiltInID.certificates, name: "certificates",
    connections: [
      flow(apple("com.apple.trustd"), to: "17.253.4.1", port: 80, protocol: .tcp),
      flow(apple("com.apple.trustd"), to: "17.253.4.1", port: 443, protocol: .tcp),
    ]),
  Kind(
    id: BuiltInID.softwareUpdateDaemon, name: "softwareUpdate.softwareupdated",
    connections: [
      flow(apple("com.apple.softwareupdated"), to: "17.253.4.1", port: 443, protocol: .tcp),
      flow(apple("com.apple.softwareupdated"), to: "17.253.4.1", port: 80, protocol: .tcp),
    ]),
  Kind(
    id: BuiltInID.softwareUpdateAssets, name: "softwareUpdate.mobileassetd",
    connections: [
      flow(apple("com.apple.mobileassetd"), to: "17.253.4.1", port: 443, protocol: .tcp)
    ]),
  Kind(
    id: BuiltInID.applePush, name: "applePush",
    connections: [
      flow(apple("com.apple.apsd"), to: "17.188.1.1", port: 5223, protocol: .tcp),
      flow(apple("com.apple.apsd"), to: "17.188.1.1", port: 443, protocol: .tcp),
    ]),
]

/// Each built-in rule allows a flow of its kind, and it is that rule the verdict names.
@Test(arguments: kinds)
private func aFlowOfItsKindIsAllowedByItsRule(_ kind: Kind) {
  for connection in kind.connections {
    let evaluation = snapshot.evaluate(connection, at: now)
    #expect(evaluation.verdict == .allow)
    guard case .rule(let decision) = evaluation.reason else {
      Issue.record("\(kind.name): no rule decided \(connection)")
      continue
    }
    #expect(decision.winner?.ruleID == kind.id)
  }
}

/// The table is what the design decided: every id has a kind above and the other way round, all
/// are `allow` rules of `high` priority, built in, on, each in force.
@Test func theTableHasTheDecidedRules() {
  let table = BuiltInRules.shipped
  #expect(table.version == 1)
  #expect(table.table.map(\.id) == kinds.map(\.id))
  #expect(Set(table.table.map(\.id)).count == table.table.count)
  for rule in table.rules {
    #expect(rule.definition.action == .allow)
    #expect(rule.definition.priority == .high)
    #expect(rule.origin == .builtIn && rule.enabled)
  }
  // Notes are one plain sentence of at most 20 words.
  for entry in table.table {
    #expect(entry.notes.split(separator: " ").count <= 20)
  }
}

private struct Refused: Sendable, CustomTestStringConvertible {
  let name: String
  let connection: ConnectionAttempt
  var testDescription: String { name }
}

private let refused: [Refused] = [
  Refused(
    name: "a program that is not Apple's on 123",
    connection: flow(someApp, to: "17.253.4.125", port: 123, protocol: .udp)),
  Refused(
    name: "an Apple program with another job on 123",
    connection: flow(apple("com.apple.trustd"), to: "17.253.4.125", port: 123, protocol: .udp)),
  Refused(
    name: "time over tcp",
    connection: flow(apple("com.apple.timed"), to: "17.253.4.125", port: 123, protocol: .tcp)),
  Refused(
    name: "port 54 is not DNS", connection: flow(someApp, to: "9.9.9.9", port: 54, protocol: .udp)),
  Refused(
    name: "DNS over TLS is not DNS",
    connection: flow(someApp, to: "9.9.9.9", port: 853, protocol: .tcp)),
  Refused(
    name: "a program that is not Apple's named like trustd",
    connection: flow(
      ProcessIdentity(codeID: CodeID("ABCDE12345/com.apple.trustd"), path: nil), to: "1.1.1.1",
      port: 443, protocol: .tcp)),
  Refused(
    name: "trustd to a port outside 80 and 443",
    connection: flow(apple("com.apple.trustd"), to: "17.253.4.1", port: 8443, protocol: .tcp)),
  Refused(
    name: "a program with no known identity on 443",
    connection: flow(unsigned, to: "17.253.4.1", port: 443, protocol: .tcp)),
  Refused(
    name: "an outside address is not loopback",
    connection: flow(someApp, to: "128.0.0.1", port: 3000, protocol: .tcp)),
  Refused(
    name: "an address in the local network is not loopback",
    connection: flow(someApp, to: "192.168.1.5", port: 3000, protocol: .tcp)),
  Refused(
    name: "Bonjour to a server outside the multicast address",
    connection: flow(
      apple("com.apple.mDNSResponder"), to: "9.9.9.9", port: 5353, protocol: .udp)),
  Refused(
    name: "another program sending to the Bonjour address",
    connection: flow(someApp, to: "224.0.0.251", port: 5353, protocol: .udp)),
  Refused(
    name: "push on a port that is not 5223 or 443",
    connection: flow(apple("com.apple.apsd"), to: "17.188.1.1", port: 80, protocol: .tcp)),
  Refused(
    name: "DHCP from another program",
    connection: flow(someApp, to: "192.168.1.1", port: 68, protocol: .udp, direction: .incoming)),
]

@Test(arguments: refused)
private func aFlowOutsideTheTableIsNotAllowed(_ case: Refused) {
  let evaluation = snapshot.evaluate(`case`.connection, at: now)
  #expect(evaluation.verdict == .deny)
  #expect(evaluation.reason == .noRule(.silentDeny))
}
