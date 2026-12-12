import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private let person = Caller(
  role: .admin, identity: CallerIdentity(kind: .app, name: "app", session: UUID()))

private func session(with service: PolicyService) -> ControlSession {
  ControlSession { _ in
    ControlClient(transport: InProcessTransport(service: service, caller: person))
  }
}

private func service(holding alert: ConnectionAlert) async -> PolicyService {
  let service = PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0"))
  _ = await service.registerAlert(alert)
  return service
}

private func selection(
  _ alert: ConnectionAlert, _ change: (inout AlertSelection) -> Void = { _ in }
) -> AlertSelection {
  var selection = AlertSelection(AlertChoices(AlertCard(alert)))
  change(&selection)
  return selection
}

private func held() -> ConnectionAlert {
  ConnectionAlert(
    id: UUID(), openedAt: Date(timeIntervalSince1970: 1_800_000_000),
    codeID: CodeID("ABCDE12345/com.example.app"), hostname: "api.example.com", port: 443)
}

@Test func theAlertsAreListedThroughTheControlAPI() async throws {
  let alert = held()
  let queue = try await session(with: await service(holding: alert)).alertQueue().get()
  #expect(queue.current?.id == alert.id)
}

/// A narrow answer is sent at once, without asking the owner.
@Test func aNarrowAnswerAsksNoOne() async throws {
  let alert = held()
  let owner = Owner(answer: false)
  let session = session(with: await service(holding: alert))
  let outcome = await session.answer(
    selection(alert) { $0.set(duration: .once) }, alert: alert
  ) { await owner.confirm($0) }
  #expect(outcome.succeeded && outcome.message == "Allowed this once.")
  #expect(owner.asked.withLock { $0 }.isEmpty)
  #expect(try await session.alertQueue().get().open.isEmpty)
}

/// The panel's defaults, sent as they are, allow this host and port for ever and ask no one.
@Test func theDefaultAnswerAllowsForEverWithoutAsking() async throws {
  let alert = held()
  let owner = Owner(answer: false)
  let session = session(with: await service(holding: alert))
  let outcome = await session.answer(selection(alert), alert: alert) { await owner.confirm($0) }
  #expect(outcome.succeeded && outcome.message == "Allowed, and the rule is saved.")
  #expect(owner.asked.withLock { $0 }.isEmpty)
  let rules = try await session.call { try await $0.rules() }.get().filter { $0.origin == .alert }
  #expect(rules.count == 1 && rules[0].lifetime == .forever)
}

/// A broad allow is sent only after the owner confirmed, and then says so.
@Test func aBroadAllowWaitsForTheOwner() async throws {
  let alert = held()
  let broad = selection(alert) {
    $0.set(verdict: .allow)
    $0.set(server: .anyServer)
    $0.set(duration: .always)
  }
  let declined = Owner(answer: false)
  let session = session(with: await service(holding: alert))
  let refused = await session.answer(broad, alert: alert) { await declined.confirm($0) }
  #expect(!refused.succeeded && refused.message.contains("nothing was sent"))
  #expect(
    declined.asked.withLock { $0 } == ["allow a program to reach any server on port 443 for ever"])
  #expect(try await session.alertQueue().get().open.count == 1)
  #expect(
    try await session.call { try await $0.rules() }.get().filter { $0.origin == .alert }.isEmpty)

  let confirmed = Owner(answer: true)
  let sent = await session.answer(broad, alert: alert) { await confirmed.confirm($0) }
  #expect(sent.succeeded && sent.message == "Allowed, and the rule is saved.")
  #expect(confirmed.asked.withLock { $0.count } == 1)
  #expect(try await session.alertQueue().get().open.isEmpty)
}

/// A deny never asks, however wide or lasting.
@Test func aDenyAsksNoOne() async throws {
  let alert = held()
  let owner = Owner(answer: false)
  let session = session(with: await service(holding: alert))
  let outcome = await session.answer(
    selection(alert) {
      $0.set(verdict: .deny)
      $0.set(server: .anyServer)
      $0.set(port: .anyPort)
      $0.set(duration: .always)
    }, alert: alert
  ) { await owner.confirm($0) }
  #expect(outcome.succeeded && outcome.message == "Denied, and the rule is saved.")
  #expect(owner.asked.withLock { $0 }.isEmpty)
}

@Test func anAlertThatIsGoneSaysSo() async {
  let alert = held()
  let session = session(
    with: PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "0.1.0")))
  let outcome = await session.answer(selection(alert), alert: alert) { _ in true }
  #expect(!outcome.succeeded && outcome.message.contains("gone already"))
}

@Test func anAlertThisAppCannotReadIsNeverAnswered() async {
  var newer = held()
  newer.status = .unknown(.string("snoozed"))
  let owner = Owner(answer: true)
  let outcome = await session(
    with: await service(holding: newer)
  ).answer(selection(newer), alert: newer) { await owner.confirm($0) }
  #expect(!outcome.succeeded)
  #expect(owner.asked.withLock { $0 }.isEmpty)
}
