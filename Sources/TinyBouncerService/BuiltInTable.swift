import Foundation
import TinyBouncerCore

/// The constant id of each built-in rule, as the design names it. The app keeps its wording by
/// the same UUIDs (`BuiltInCatalog`); the tests hold the two lists to each other.
public enum BuiltInID {
  public static let dnsUDP = id(1)
  public static let dnsTCP = id(2)
  public static let dhcp = id(3)
  public static let loopbackIPv4 = id(4)
  public static let loopbackIPv6 = id(5)
  public static let bonjourIPv4 = id(6)
  public static let bonjourIPv6 = id(7)
  public static let time = id(8)
  public static let certificates = id(9)
  public static let softwareUpdateDaemon = id(10)
  public static let softwareUpdateAssets = id(11)
  public static let applePush = id(12)

  private static func id(_ number: Int) -> UUID {
    UUID(uuidString: String(format: "5C0B7A10-0000-4000-8000-%012d", number))!
  }
}

/// The entries of `BuiltInRules.shipped`. Every entry is an `allow` rule of `high` priority for
/// anyone's traffic (`owner: anyone`: the table names no owner).
enum BuiltInTable {
  static let entries: [BuiltInRule] = [
    // DNS for any program: a lookup is credited to the program that asked, not to the resolver.
    entry(
      BuiltInID.dnsUDP, .any, .any, [53], .udp,
      "DNS lookups, which every app needs. Note: a program could also use DNS to send data out."),
    entry(
      BuiltInID.dnsTCP, .any, .any, [53], .tcp,
      "DNS lookups, which every app needs. Note: a program could also use DNS to send data out."),
    // Both ways: the log shows bootpd receiving on udp/68.
    entry(
      BuiltInID.dhcp, apple("bootpd"), .any, [67, 68], .udp,
      "Getting a network address from the router.", direction: .both),
    entry(
      BuiltInID.loopbackIPv4, .any, range("127.0.0.0/8"), nil, .any,
      "Connections that stay inside this Mac.", direction: .both),
    entry(
      BuiltInID.loopbackIPv6, .any, range("::1"), nil, .any,
      "Connections that stay inside this Mac.", direction: .both),
    entry(
      BuiltInID.bonjourIPv4, apple("mDNSResponder"), range("224.0.0.251"), [5353], .udp,
      "Finding printers, speakers and other devices on the local network."),
    entry(
      BuiltInID.bonjourIPv6, apple("mDNSResponder"), range("ff02::fb"), [5353], .udp,
      "Finding printers, speakers and other devices on the local network."),
    entry(BuiltInID.time, apple("timed"), .any, [123], .udp, "Keeping the clock right."),
    entry(
      BuiltInID.certificates, apple("trustd"), .any, [80, 443], .tcp,
      "Checking that websites' certificates have not been revoked."),
    entry(
      BuiltInID.softwareUpdateDaemon, apple("softwareupdated"), .any, [80, 443], .tcp,
      "macOS updates and system assets."),
    entry(
      BuiltInID.softwareUpdateAssets, apple("mobileassetd"), .any, [80, 443], .tcp,
      "macOS updates and system assets."),
    entry(
      BuiltInID.applePush, apple("apsd"), .any, [5223, 443], .tcp,
      "Apple's push notifications for apps and Messages."),
  ]

  private static func apple(_ program: String) -> ProcessMatch {
    .codeID(CodeID(platformSigningID: "com.apple.\(program)")!)
  }

  private static func range(_ text: String) -> RemoteMatch {
    .ip(IPRange(text)!)
  }

  private static func entry(
    _ id: UUID, _ process: ProcessMatch, _ remote: RemoteMatch, _ ports: [UInt16]?,
    _ protocol: ProtocolMatch, _ notes: String, direction: DirectionMatch = .outgoing
  ) -> BuiltInRule {
    BuiltInRule(
      id: id,
      definition: RuleDefinition(
        process: process, owner: .anyone, remote: remote,
        ports: ports.map { .only($0.map { PortRange($0) }) } ?? .any, protocol: `protocol`,
        direction: direction, action: .allow, priority: .high),
      notes: notes)
  }
}
