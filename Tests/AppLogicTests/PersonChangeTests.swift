import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Synchronization
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private func mode(_ session: ControlSession) async throws -> Open<OperationMode> {
  try await session.call { try await $0.status() }.get().mode
}

private func auditCount(_ session: ControlSession) async throws -> Int {
  try await session.call { try await $0.audit().entries }.get().count
}

/// A move the service calls tightening (the demo starts in alert) is made without asking; one
/// it calls widening asks the owner first, with the app's own reason.
@Test(arguments: [
  (OperationMode.silentDeny, false), (.silentAllow, true),
])
func onlyAWideningMoveAsksTheOwner(to target: OperationMode, asks: Bool) async throws {
  let session = ControlSession { _ in appClient() }
  let owner = Owner(answer: true)
  let outcome = await session.make(.setMode(target)) { await owner.confirm($0) }
  #expect(outcome.succeeded)
  #expect(try await mode(session) == .known(target))
  let asked = owner.asked.withLock { $0 }
  #expect(asked == (asks ? [PersonChange.setMode(target).reason] : []))
}

/// Without the owner's confirmation the widening change is not sent: the mode and the audit log
/// are as they were.
@Test func aDeclinedWideningChangeSendsNothing() async throws {
  let session = ControlSession { _ in appClient() }
  let audit = try await auditCount(session)
  let owner = Owner(answer: false)
  let outcome = await session.make(.setMode(.silentAllow)) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(outcome.message.contains("nothing was sent"))
  #expect(try await mode(session) == .known(.alert))
  #expect(try await auditCount(session) == audit)
}

/// A refusal of the dry run, such as the mode it is in already, asks nobody.
@Test func aRefusedDryRunAsksNobody() async {
  let session = ControlSession { _ in appClient() }
  let owner = Owner(answer: true)
  let outcome = await session.make(.setMode(.alert)) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(outcome.message.hasPrefix("Not changed. "))
  #expect(owner.asked.withLock { $0 }.isEmpty)
}

/// Answers every dry run with `wouldApply` and the given effect, or none, and records the calls.
private final class DryRunService: ControlTransport {
  let effect: ChangeEffect?
  let calls = Mutex<[String]>([])

  init(effect: ChangeEffect?) { self.effect = effect }

  func send(_ request: Data) async throws(ControlError) -> Data {
    let envelope = try? JSONDecoder().decode(RequestEnvelope.self, from: request)
    calls.withLock { $0.append(envelope.map { "\($0.request)" } ?? "unreadable") }
    let outcome = ChangeOutcome(status: .known(.wouldApply), effect: effect.map(Open.known))
    return try! JSONEncoder().encode(ResponseEnvelope(.success(.change(outcome))))
  }
}

/// A dry run that does not say tightening asks the owner; one without an effect is not read as
/// an answer at all. Either way a declined or unread change sends nothing after the dry run.
@Test(arguments: [(ChangeEffect.widening, 1), (nil, 0)] as [(ChangeEffect?, Int)])
func anythingButTighteningIsNotSentUnasked(effect: ChangeEffect?, asked: Int) async {
  let service = DryRunService(effect: effect)
  let session = ControlSession { _ in ControlClient(transport: service) }
  let owner = Owner(answer: false)
  let outcome = await session.make(.setMode(.silentDeny)) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0.count } == asked)
  #expect(service.calls.withLock { $0.count } == 1)
}

/// The control's words name each mode the service has and say the build does not enforce it.
@Test func eachModeIsWordedWithWhatThisBuildEnforces() {
  #expect(Set(ModeWords.all) == Set(OperationMode.allCases))
  for mode in ModeWords.all {
    #expect(
      ModeWords.line(mode).hasSuffix(
        "Not enforced by this build yet: its filter drops only example.com and its"
          + " subdomains."))
  }
  #expect(
    PersonChange.setMode(.silentAllow).reason
      == "change the mode to allow unknown, which may let more traffic through")
}
