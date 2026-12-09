import Foundation
import TinyBouncerCore

let browserCodeID = "ABCDE12345/com.example.browser"
let browserPath = "/Applications/Example Browser.app/Contents/MacOS/Example Browser"
let helperCodeID = "ABCDE12345/com.example.helper"
let helper = ProcessIdentity(codeID: helperCodeID, path: "/usr/libexec/example-helper")

/// A rule that covers everything unless told otherwise, enabled.
func rule(
  id: UUID = UUID(),
  process: ProcessMatch = .any,
  via: ProcessMatch? = nil,
  owner: OwnerMatch = .anyone,
  remote: RemoteMatch = .any,
  ports: PortMatch = .any,
  protocol: ProtocolMatch = .any,
  direction: DirectionMatch = .both,
  action: RuleAction = .allow,
  priority: RulePriority = .normal,
  lifetime: RuleLifetime = .forever,
  profile: String? = nil,
  enabled: Bool = true,
  createdAt: Date = Date(timeIntervalSince1970: 1_790_000_000)
) -> Rule {
  Rule(
    id: id,
    definition: RuleDefinition(
      process: process, via: via, owner: owner, remote: remote, ports: ports,
      protocol: `protocol`, direction: direction, action: action, priority: priority),
    lifetime: lifetime, profile: profile, enabled: enabled, origin: .user, createdBy: "test",
    createdAt: createdAt)
}

extension Rule {
  /// The rule as a snapshot holds it, written out here rather than taken from the snapshot, so
  /// the tests that compare against it can catch the snapshot getting it wrong.
  var entry: PolicySnapshot.Entry {
    let expires: Date? = if case .until(let date) = lifetime { date } else { nil }
    return PolicySnapshot.Entry(ruleID: id, definition: definition, expires: expires)
  }
}

/// The example browser, run by the logged-in user, opening a TCP connection to port 443.
func connection(
  host: String? = nil,
  ip: String? = nil,
  port: UInt16? = 443,
  protocol: NetworkProtocol = .tcp,
  direction: Direction = .outgoing,
  owner: ProcessOwner = .me,
  codeID: String? = browserCodeID,
  path: String? = browserPath,
  via: ProcessIdentity? = nil
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: ProcessIdentity(codeID: codeID, path: path), via: via, owner: owner,
    remoteHostname: host, remoteAddress: ip.map { InternetAddress($0)! }, port: port,
    protocol: `protocol`, direction: direction)
}

func ipRange(_ text: String) -> RemoteMatch {
  .ip(IPRange(text)!)
}

func ports(_ ranges: PortRange...) -> PortMatch {
  .only(ranges)
}
