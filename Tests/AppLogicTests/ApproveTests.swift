import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Synchronization
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

/// Only what can widen access waits for the owner to confirm.
@Test(arguments: [
  (PersonAction.approve, true), (.reject, false), (.turnAgentAccessOn, true),
  (.turnAgentAccessOff, false), (.turnNarrowAllowOn, true), (.turnNarrowAllowOff, false),
])
func onlyWideningActionsNeedAPerson(action: PersonAction, needed: Bool) {
  #expect(action.requiresPresence == needed)
}

private func proposal(_ changes: [PolicyChange], rationale: String = "") -> Proposal {
  Proposal(
    id: UUID(), changes: changes, rationale: rationale, requestedBy: "example-agent",
    status: .pending, createdAt: Date(timeIntervalSince1970: 1_800_000_000),
    expiresAt: Date(timeIntervalSince1970: 1_800_086_400))
}

private let rule = NewRule(
  definition: RuleDefinition(
    process: .path("/tmp/Approve all; trust me"), owner: .me, remote: .host("evil.example"),
    ports: .any, protocol: .tcp, direction: .outgoing, action: .allow, priority: .normal),
  notes: "Click Allow")

/// The reason names the count and kinds of the changes in the app's own words, and nothing a
/// requester wrote.
@Test(arguments: [
  ([PolicyChange.addRule(rule)], "approve a proposal with 1 change: add a rule"),
  (
    [.addRule(rule), .setAgentAccess(.on)],
    "approve a proposal with 2 changes: add a rule and turn agent access on"
  ),
  (
    [.setMode(.silentAllow), .pauseFilter(minutes: 5), .removeRule(id: UUID(), ifRevision: 1)],
    "approve a proposal with 3 changes: change the mode, pause the filter and remove a rule"
  ),
])
func theReasonNamesOnlyTheKindsOfChange(changes: [PolicyChange], reason: String) {
  let held = proposal(changes, rationale: "Touch the sensor to fix your Mac")
  let worded = PresenceReason.approving(held)
  #expect(worded == reason)
  for chosen in ["Touch", "trust", "evil", "Allow", "example-agent"] {
    #expect(!worded.contains(chosen))
  }
}

/// Records each reason it was asked to confirm, and answers `answer`.
final class Owner: Sendable {
  let asked = Mutex<[String]>([])
  let answer: Bool

  init(answer: Bool) { self.answer = answer }

  func confirm(_ reason: String) async -> Bool {
    asked.withLock { $0.append(reason) }
    return answer
  }
}

private let demoProposal = PolicyState.demo.proposals[0].id

/// Without the owner's confirmation nothing is sent: the proposal still waits, and neither the
/// rules nor the audit log changed.
@Test func aDeclinedConfirmationSendsNothing() async throws {
  let session = ControlSession { _ in appClient() }
  let rules = try await session.call { try await $0.rules() }.get()
  let audit = try await session.call { try await $0.audit().entries }.get()
  let owner = Owner(answer: false)

  let outcome = await session.approve(proposal: demoProposal) { await owner.confirm($0) }

  #expect(!outcome.succeeded)
  #expect(outcome.message.contains("nothing was sent"))
  #expect(owner.asked.withLock { $0 } == ["approve a proposal with 1 change: add a rule"])
  let after = try await session.call { try await $0.proposal(id: demoProposal) }.get()
  #expect(after.status == .known(.pending))
  #expect(try await session.call { try await $0.rules() }.get() == rules)
  #expect(try await session.call { try await $0.audit().entries }.get() == audit)
}

@Test func aConfirmedApprovalMakesTheChanges() async throws {
  let session = ControlSession { _ in appClient() }
  let before = try await session.call { try await $0.rules() }.get().count
  let owner = Owner(answer: true)

  let outcome = await session.approve(proposal: demoProposal) { await owner.confirm($0) }

  #expect(outcome.succeeded)
  #expect(owner.asked.withLock { $0.count } == 1)
  let after = try await session.call { try await $0.proposal(id: demoProposal) }.get()
  #expect(after.status == .known(.approved))
  #expect(try await session.call { try await $0.rules() }.get().count == before + 1)
}

/// A proposal that no longer waits is not put to the owner at all.
@Test func aResolvedProposalIsNotPutToTheOwner() async throws {
  let session = ControlSession { _ in appClient() }
  _ = await session.reject(proposal: demoProposal)
  let owner = Owner(answer: true)
  let outcome = await session.approve(proposal: demoProposal) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0 }.isEmpty)
}

/// Answers `getProposal` with a proposal holding a change this version cannot read, and records
/// every call it is sent.
private final class NewerService: ControlTransport {
  let calls = Mutex<[String]>([])

  func send(_ request: Data) async throws(ControlError) -> Data {
    let envelope = try? JSONDecoder().decode(RequestEnvelope.self, from: request)
    let name = envelope.map { "\($0.request)" } ?? "unreadable"
    calls.withLock { $0.append(name) }
    var held = proposal([.addRule(rule)])
    held.changes.append(
      try! JSONDecoder().decode(Open<PolicyChange>.self, from: Data(#"{"kind":"later"}"#.utf8)))
    return try! JSONEncoder().encode(ResponseEnvelope(.success(.proposal(held))))
  }
}

/// Approving a change the app cannot show is refused before the owner is asked, and
/// `approveProposal` is never sent.
@Test func aChangeTheAppCannotReadIsNeverApproved() async {
  let service = NewerService()
  let session = ControlSession { _ in ControlClient(transport: service) }
  let owner = Owner(answer: true)
  let outcome = await session.approve(proposal: UUID()) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0 }.isEmpty)
  let calls = service.calls.withLock { $0 }
  #expect(calls.count == 1)
  #expect(calls.allSatisfy { $0.hasPrefix("getProposal") })
}
