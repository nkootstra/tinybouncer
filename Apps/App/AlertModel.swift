import AppLogic
import ControlAPI
import Foundation
import Observation
import TinyBouncerCore

/// The connection alerts as the panel shows them: the queue as last read, the pick for the alert
/// on screen, and what came of the last answer. A thin client: it reads the alerts through the
/// Control API and sends each answer as one call (`PolicyModel.answerAlert`); the rule an answer
/// makes is the service's.
///
/// It also keeps the extension told the app is here: `start()` waits on the extension for a change
/// to the alerts, one wait after another, and the extension holds flows for an answer only while
/// one is open (`AlertWakeClient`).
@MainActor
@Observable
final class AlertModel {
  private(set) var queue = AlertQueue.empty
  /// The pick for `queue.current`; nil when none is on screen.
  private(set) var selection: AlertSelection?
  /// Whether the panel's buttons may be used: not for the first second each alert is on screen.
  private(set) var buttonsEnabled = false
  private(set) var isAnswering = false
  private(set) var outcome: DecisionOutcome?

  @ObservationIgnored private let policy: PolicyModel
  @ObservationIgnored private let wake = AlertWakeClient()
  @ObservationIgnored private var lockout = AlertLockout()
  @ObservationIgnored private var watcher: Task<Void, Never>?
  @ObservationIgnored private var unlock: Task<Void, Never>?

  init(policy: PolicyModel) {
    self.policy = policy
  }

  /// Watches for alerts for as long as the app runs: lists them, waits for a change, lists again.
  /// A wait the extension does not answer is retried after a pause that grows to
  /// `AlertWatchSchedule.longest`; a copy that can never connect stops.
  func start() {
    guard watcher == nil else { return }
    watcher = Task { [weak self] in
      var revision = -1
      var schedule = AlertWatchSchedule()
      while !Task.isCancelled, let self {
        if policy.connection == .notThisBuild { return }
        await refresh()
        let next = await wake.wait(since: revision)
        if let next { revision = next }
        let pause = schedule.next(afterWaitFailed: next == nil)
        if pause > .zero { try? await Task.sleep(for: pause) }
      }
    }
  }

  /// Reads the alerts again; a failed read leaves what was shown, so a panel does not vanish
  /// under the person's hand because one read failed.
  func refresh() async {
    guard case .success(let read) = await policy.listAlerts() else { return }
    apply(read)
  }

  private func apply(_ read: AlertQueue) {
    let previous = queue.current?.id
    queue = read
    let current = read.current
    if current?.id != previous {
      selection = current.map { AlertSelection(AlertChoices($0)) }
      lockout.show(current?.id, at: Date())
      buttonsEnabled = false
      unlock?.cancel()
      if let id = current?.id {
        unlock = Task { [weak self] in
          try? await Task.sleep(for: .seconds(AlertLockout.delay))
          guard !Task.isCancelled, let self, queue.current?.id == id else { return }
          buttonsEnabled = true
        }
      }
    }
  }

  func set(server: AlertServer) { selection?.set(server: server) }
  func set(port: AlertPort) { selection?.set(port: port) }
  func set(duration: AlertDuration) { selection?.set(duration: duration) }

  /// Sends the pick as `verdict`, once the buttons are enabled; Allow of a broad or lasting
  /// answer waits for the owner's Touch ID or password first.
  func answer(_ verdict: AlertVerdict) {
    guard var pick = selection else { return }
    pick.set(verdict: verdict)
    send(pick)
  }

  /// Escape: deny this connection once, whatever else is picked, when the alert offers it.
  func denyOnce() {
    guard let card = queue.current else { return }
    let choices = AlertChoices(card)
    guard choices.durations.contains(.once) else { return }
    var pick = AlertSelection(choices)
    pick.set(verdict: .deny)
    pick.set(duration: .once)
    send(pick)
  }

  /// A key the panel got, which does what `PanelKey` says.
  func key(_ key: PanelKey) {
    switch key.action {
    case .denyOnce: denyOnce()
    case .nothing: break
    }
  }

  private func send(_ pick: AlertSelection) {
    guard let card = queue.current, !isAnswering, lockout.isOpen(at: Date()) else { return }
    isAnswering = true
    Task {
      outcome = await policy.answerAlert(pick, alert: card.alert)
      isAnswering = false
      await refresh()
    }
  }
}
