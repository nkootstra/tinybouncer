import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private func state(_ setting: AgentNarrowAllow) -> PolicyState {
  PolicyState(
    rules: [], filter: .running, mode: .alert, agentNarrowAllow: setting,
    extensionHealth: .healthy, productVersion: "0.0.0-test")
}

private func setting(_ session: ControlSession) async throws -> Open<AgentNarrowAllow>? {
  try await session.call { try await $0.status() }.get().agentNarrowAllow
}

/// Turning it on gives agents power, so it waits for the owner: declined, nothing is sent.
@Test func turningNarrowAllowOnWithoutTheOwnerSendsNothing() async throws {
  let session = ControlSession { _ in appClient(state: state(.off)) }
  let owner = Owner(answer: false)
  let outcome = await session.setNarrowAllow(.on) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0 } == [PresenceReason.narrowAllowOn])
  #expect(try await setting(session) == .known(.off))
  #expect(try await session.call { try await $0.audit().entries }.get().isEmpty)
}

@Test func turningNarrowAllowOnWithTheOwnerTurnsItOn() async throws {
  let session = ControlSession { _ in appClient(state: state(.off)) }
  let owner = Owner(answer: true)
  let outcome = await session.setNarrowAllow(.on) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(try await setting(session) == .known(.on))
}

/// Turning it off only takes power away: sent at once, asking nobody.
@Test func turningNarrowAllowOffAsksNobody() async throws {
  let session = ControlSession { _ in appClient(state: state(.on)) }
  let owner = Owner(answer: false)
  let outcome = await session.setNarrowAllow(.off) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(owner.asked.withLock { $0 }.isEmpty)
  #expect(try await setting(session) == .known(.off))
}

private func status(_ setting: AgentNarrowAllow?, degraded: Bool = false) -> FirewallStatus {
  FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: degraded ? .degraded : .healthy,
    storeIssue: degraded ? .unreadable : nil, agentAccess: .on, agentNarrowAllow: setting,
    productVersion: "0.1.0")
}

/// On only when the service says on; offered only while it reports a state and accepts changes.
@Test(arguments: [
  (status(.on), true, true),
  (status(.off), false, true),
  (status(.off, degraded: true), false, false),
  (status(nil), false, false),
])
func theNarrowAllowSwitchFollowsTheService(status: FirewallStatus, isOn: Bool, canSwitch: Bool) {
  let shown = NarrowAllowState(status)
  #expect(shown.isOn == isOn)
  #expect(shown.canSwitch == canSwitch)
  #expect(!shown.sentence.isEmpty)
}

@Test func anUnknownNarrowAllowIsNeverOn() throws {
  var reported = status(.on)
  reported.agentNarrowAllow = try JSONDecoder().decode(
    Open<AgentNarrowAllow>.self, from: Data(#""sometimes""#.utf8))
  let shown = NarrowAllowState(reported)
  #expect(!shown.isOn)
  #expect(!shown.canSwitch)
}

/// A proposal to turn it on is worded for what it gives, in the app's words.
@Test func theProposalToTurnItOnSaysWhatItGives() {
  let words = ProposalWords.kind(of: .known(.setAgentNarrowAllow(.on)))
  #expect(words == "let agents allow narrowly")
}
