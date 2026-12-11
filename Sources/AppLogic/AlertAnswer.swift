import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

extension ControlSession {
  /// The alerts the extension holds flows for: one call, `listAlerts`.
  public func alertQueue() async -> Result<AlertQueue, ControlError> {
    await call { client in AlertQueue(try await client.alerts()) }
  }

  /// Answers `selection`'s alert: one call, `answerAlert`. An answer that needs the owner
  /// (`AlertSelection.needsPresence`) is sent only once `confirm` returns true for the reason in
  /// the app's words, and then says so (`presenceChecked`); any other is sent at once. When
  /// `confirm` returns false nothing is sent and the alert stays open.
  public func answer(
    _ selection: AlertSelection, alert: ConnectionAlert,
    confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> DecisionOutcome {
    guard selection.canSend else {
      return DecisionOutcome(
        succeeded: false, message: "Not answered: this app cannot read this alert.")
    }
    let checked = selection.needsPresence
    if checked, await !confirm(AlertWords.reason(selection, alert: alert)) {
      return DecisionOutcome(
        succeeded: false,
        message: "Not answered: the system did not confirm it is you, so nothing was sent.")
    }
    let choice = selection.choice
    switch await call({ client in
      try await client.answerAlert(id: alert.id, answer: choice, presenceChecked: checked)
    }) {
    case .success(let outcome):
      return DecisionOutcome(succeeded: true, message: Self.words(outcome))
    case .failure(.notFound):
      return DecisionOutcome(
        succeeded: false,
        message: "Not answered: the alert is gone already, as its connections were let through.")
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not answered. " + ControlErrorText.sentence(error))
    }
  }

  private static func words(_ outcome: AlertOutcome) -> String {
    let verdict = outcome.verdict == .allow ? "Allowed" : "Denied"
    guard outcome.rule != nil else { return verdict + " this once." }
    if outcome.outrankedBy != nil {
      return verdict + ". A rule that outranks it decides the next connection."
    }
    return verdict + ", and the rule is saved."
  }
}
