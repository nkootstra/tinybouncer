import ControlAPI
import Foundation
import TinyBouncerCore
import TinyBouncerService

extension PolicyState {
  /// What `tinybouncer-demo` serves: fictional apps, reserved example domains and documentation
  /// address ranges, with fixed ids and dates so output is reproducible. The product version says
  /// `fake` so nobody mistakes it for a real installation.
  public static let demo = PolicyState(
    rules: [
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000001")!,
        definition: RuleDefinition(
          process: .codeID("TEAMID/com.example.browser"), owner: .me, remote: .any,
          ports: .only([PortRange(80), PortRange(443)]), protocol: .tcp, direction: .outgoing,
          action: .allow, priority: .normal),
        lifetime: .forever, enabled: true, approved: true, origin: .user, notes: "Web browsing",
        createdBy: "demo", createdAt: Date(timeIntervalSince1970: 1_767_225_600)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000002")!,
        definition: RuleDefinition(
          process: .any, owner: .anyone, remote: .domain("tracking.example.net"), ports: .any,
          protocol: .any, direction: .both, action: .deny, priority: .high),
        lifetime: .forever, enabled: true, approved: true, origin: .blocklist, createdBy: "demo",
        createdAt: Date(timeIntervalSince1970: 1_767_229_200)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000003")!,
        definition: RuleDefinition(
          process: .codeID("TEAMID/com.example.app"), owner: .me,
          remote: .ip(IPRange("192.0.2.0/24")!), ports: .only([PortRange(8443)]), protocol: .tcp,
          direction: .outgoing, action: .allow, priority: .normal),
        lifetime: .forever, profile: "Work", enabled: true, approved: true, origin: .alert,
        createdBy: "demo", createdAt: Date(timeIntervalSince1970: 1_767_232_800)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000004")!,
        definition: RuleDefinition(
          process: .path("/usr/local/bin/example-sync"), owner: .me,
          remote: .host("api.example.org"), ports: .only([PortRange(443)]), protocol: .tcp,
          direction: .outgoing, action: .allow, priority: .normal),
        lifetime: .forever, enabled: true, approved: false, origin: .agent,
        notes: "Proposed by an agent", createdBy: "example-agent",
        createdAt: Date(timeIntervalSince1970: 1_767_236_400)),
      Rule(
        id: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000005")!,
        definition: RuleDefinition(
          process: .any, owner: .system, remote: .ip(IPRange("2001:db8::/32")!), ports: .any,
          protocol: .udp, direction: .incoming, action: .deny, priority: .normal),
        lifetime: .forever, enabled: false, approved: true, origin: .import, createdBy: "demo",
        createdAt: Date(timeIntervalSince1970: 1_767_240_000)),
    ],
    filter: .running, mode: .alert, activeProfile: "Work", extensionHealth: .healthy,
    productVersion: "0.0.0-fake")
}
