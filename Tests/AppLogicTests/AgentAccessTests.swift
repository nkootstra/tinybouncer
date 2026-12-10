import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private func state(_ access: AgentAccess) -> PolicyState {
  PolicyState(
    rules: [], filter: .running, mode: .alert, agentAccess: access, extensionHealth: .healthy,
    productVersion: "0.0.0-test")
}

private func agentAccess(_ session: ControlSession) async throws -> Open<AgentAccess>? {
  try await session.call { try await $0.status() }.get().agentAccess
}

/// Turning agent access on waits for the owner: declined, nothing is sent and it stays off.
@Test func turningAgentAccessOnWithoutTheOwnerSendsNothing() async throws {
  let session = ControlSession { _ in appClient(state: state(.off)) }
  let owner = Owner(answer: false)
  let outcome = await session.setAgentAccess(.on) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0 } == [PresenceReason.agentAccessOn])
  #expect(try await agentAccess(session) == .known(.off))
  #expect(try await session.call { try await $0.audit().entries }.get().isEmpty)
}

@Test func turningAgentAccessOnWithTheOwnerTurnsItOn() async throws {
  let session = ControlSession { _ in appClient(state: state(.off)) }
  let owner = Owner(answer: true)
  let outcome = await session.setAgentAccess(.on) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(outcome.message == "Agent access is on.")
  #expect(try await agentAccess(session) == .known(.on))
}

/// Turning it off only takes power away: it is sent at once, without asking anyone.
@Test func turningAgentAccessOffAsksNobody() async throws {
  let session = ControlSession { _ in appClient(state: state(.on)) }
  let owner = Owner(answer: false)
  let outcome = await session.setAgentAccess(.off) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(owner.asked.withLock { $0 }.isEmpty)
  #expect(try await agentAccess(session) == .known(.off))
}

private func status(_ access: AgentAccess?, degraded: Bool = false) -> FirewallStatus {
  FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: degraded ? .degraded : .healthy,
    storeIssue: degraded ? .unreadable : nil, agentAccess: access, productVersion: "0.1.0")
}

/// The switch shows on only when the service says on, and is offered only while the service
/// reports a state and accepts changes.
@Test(arguments: [
  (status(.on), true, true),
  (status(.off), false, true),
  (status(.off, degraded: true), false, false),
  (status(nil), false, false),
])
func theSwitchFollowsTheService(status: FirewallStatus, isOn: Bool, canSwitch: Bool) {
  let shown = AgentAccessState(status)
  #expect(shown.isOn == isOn)
  #expect(shown.canSwitch == canSwitch)
  #expect(!shown.sentence.isEmpty)
}

@Test func anUnknownAgentAccessIsNeverOn() throws {
  var reported = status(.on)
  reported.agentAccess = try JSONDecoder().decode(
    Open<AgentAccess>.self, from: Data(#""ask""#.utf8))
  let shown = AgentAccessState(reported)
  #expect(!shown.isOn)
  #expect(!shown.canSwitch)
}
