import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerService

/// The extension's side of alerts that is not the flow path: tells the policy service what the
/// board holds, in order, and says whether an app is connected to answer.
///
/// `changed()` may be called from any thread, with any lock held elsewhere: it only leaves a
/// note, and one task takes the notes one by one, reads the board as it is then
/// (`FlowMonitor.alertPlan`) and registers or withdraws what differs. Reading the board at that
/// point rather than replaying each change means a note that is late cannot bring back an alert
/// that was answered meanwhile.
final class AlertLink: Sendable {
  static let shared = AlertLink()

  private let notes: AsyncStream<Void>.Continuation

  private init() {
    let (stream, continuation) = AsyncStream.makeStream(
      of: Void.self, bufferingPolicy: .bufferingNewest(1))
    notes = continuation
    Task.detached(priority: .utility) {
      for await _ in stream { await AlertLink.reconcile() }
    }
  }

  /// Whether an app is connected to answer alerts now. Flows are held for an answer only while
  /// it is.
  var isAppConnected: Bool { false }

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
  }
}
