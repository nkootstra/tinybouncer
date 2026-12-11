import ControlAPI
import ExtensionLogic
import Foundation
import Synchronization
import TinyBouncerService

/// The extension's side of alerts that is not the flow path: tells the policy service what the
/// board holds, in order, wakes the app when that changes, and says whether an app is connected
/// to answer (`AlertWaits`).
///
/// `changed()` may be called from any thread, with any lock held elsewhere: it only leaves a
/// note, and one task takes the notes one by one, reads the board as it is then
/// (`FlowMonitor.alertPlan`) and registers or withdraws what differs. Reading the board at that
/// point rather than replaying each change means a note that is late cannot bring back an alert
/// that was answered meanwhile.
final class AlertLink: Sendable {
  static let shared = AlertLink()

  private let notes: AsyncStream<Void>.Continuation

  private struct Waiting {
    var waits = AlertWaits()
    var replies: [UUID: @Sendable (Int) -> Void] = [:]
  }
  private let waiting = Mutex(Waiting())

  private init() {
    let (stream, continuation) = AsyncStream.makeStream(
      of: Void.self, bufferingPolicy: .bufferingNewest(1))
    notes = continuation
    Task.detached(priority: .utility) {
      for await _ in stream { await AlertLink.reconcile() }
    }
  }

  /// Whether an app is connected to answer alerts now. Flows are held for an answer only while
  /// it is. Only the app's own endpoint feeds it (`wait`), which the system admits the app's code
  /// to and no other.
  var isAppConnected: Bool { waiting.withLock { $0.waits.isAppConnected(at: Date()) } }

  /// The app waits for a change past revision `since`; `reply` is called once, with the revision.
  func wait(since: Int, delivery: Delivery, reply: @escaping @Sendable (Int) -> Void) {
    let id = UUID()
    let (start, pushedOut) = waiting.withLock {
      state -> (AlertWaits.Start, (@Sendable (Int) -> Void, Int)?) in
      let start = state.waits.wait(since: since, id: id, at: Date())
      guard case .parked(let evicted) = start else { return (start, nil) }
      state.replies[id] = reply
      // The oldest wait was pushed out already; it is answered here, since its own end finds
      // nothing parked.
      let old = evicted.flatMap { state.replies.removeValue(forKey: $0) }
      return (start, old.map { ($0, state.waits.revision) })
    }
    if let (old, revision) = pushedOut { old(revision) }
    switch start {
    case .answerNow(let revision):
      reply(revision)
    case .parked:
      let seconds = Double(AlertWaits.longest.components.seconds)
      DispatchQueue.global().asyncAfter(deadline: .now() + seconds) {
        self.finish(id, at: Date(), stillThere: true)
      }
      delivery.whenEnded { self.finish(id, at: Date(), stillThere: false) }
    }
  }

  /// Answers wait `id` with the revision, if nothing has yet.
  private func finish(_ id: UUID, at now: Date, stillThere: Bool) {
    let answer = waiting.withLock { state -> (@Sendable (Int) -> Void, Int)? in
      guard let revision = state.waits.end(id, at: now, stillThere: stillThere),
        let reply = state.replies.removeValue(forKey: id)
      else { return nil }
      return (reply, revision)
    }
    if let (reply, revision) = answer { reply(revision) }
  }

  /// The board changed: tell the service.
  func changed() {
    notes.yield()
  }

  private static func reconcile() async {
    let plan = FlowMonitor.shared.alertPlan()
    guard !plan.isEmpty else { return }
    let service = await ServiceHost.shared.service()
    for alert in plan.register where await !service.registerAlert(alert) {
      ServiceHost.logger.error("The service refused an alert: it keeps too many")
    }
    for id in plan.withdraw { await service.withdrawAlert(id) }
    shared.wake()
  }

  /// The service knows what changed: every parked wait hears the new revision.
  private func wake() {
    let answers = waiting.withLock { state -> [(@Sendable (Int) -> Void, Int)] in
      let (revision, released) = state.waits.changed(at: Date())
      return released.compactMap { id in
        state.replies.removeValue(forKey: id).map { ($0, revision) }
      }
    }
    for (reply, revision) in answers { reply(revision) }
  }
}
