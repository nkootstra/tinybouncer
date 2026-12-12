import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

/// A change a person makes from the app's controls, outside a proposal. The app is served as
/// `admin`, so the service applies even a widening change at once; whether one widens is the
/// service's answer, never the app's: the app asks first with a dry run, and only a change the
/// service calls tightening is sent without the owner's confirmation.
public enum PersonChange: Hashable, Sendable {
  case setMode(OperationMode)
  /// Allow every connection for `minutes`, from 1 to `PolicyChange.maximumPauseMinutes`.
  case pause(minutes: Int)
  case resume
  /// Switch the built-in rule `id`, last read at `revision`, on or off. `sentence` is what the app
  /// says of it, escaped already.
  case switchBuiltIn(id: UUID, revision: Int, on: Bool, sentence: String)

  /// The pauses the menu-bar item offers, in minutes.
  public static let pauseChoices = [5, 15, 30, 60]

  /// What the system shows when it asks the owner to confirm, in the app's own words; macOS shows
  /// it as the end of "“Tiny Bouncer” is trying to …".
  public var reason: String {
    switch self {
    case .setMode(let mode):
      "change the mode to \(ModeWords.title(mode).lowercased()), which may let more traffic through"
    case .pause(let minutes):
      "pause the filter for \(FilterWords.minutes(minutes)), allowing every connection"
    case .resume:
      "resume the filter"
    case .switchBuiltIn(_, _, let on, let sentence):
      on
        ? BuiltInWords.onReason(sentence)
        : "switch off a built-in rule: \(sentence)"
    }
  }

  /// What came of it when it was made, in the app's words.
  var doneSentence: String {
    switch self {
    case .setMode(let mode): "The mode is \(ModeWords.title(mode).lowercased()) now."
    case .pause(let minutes): "The filter is paused for \(FilterWords.minutes(minutes))."
    case .resume: "The filter runs again."
    case .switchBuiltIn(_, _, let on, _):
      "The built-in rule is \(on ? "on" : "off") now."
    }
  }

  fileprivate func send(_ client: ControlClient, dryRun: Bool) async throws(ControlError)
    -> ChangeOutcome
  {
    switch self {
    case .setMode(let mode): try await client.setMode(mode, dryRun: dryRun)
    case .pause(let minutes): try await client.pauseFilter(minutes: minutes, dryRun: dryRun)
    case .resume: try await client.resumeFilter(dryRun: dryRun)
    case .switchBuiltIn(let id, let revision, let on, _):
      try await client.updateRule(
        id: id, ifRevision: revision, set: RuleUpdate(enabled: on), dryRun: dryRun)
    }
  }
}

/// The modes as the app's control shows them, in plain words, and what each does.
public enum ModeWords {
  /// The modes the service has, in the control's order.
  public static let all: [OperationMode] = [.alertOnRisk, .alert, .silentAllow, .silentDeny]

  /// The segment's title.
  public static func title(_ mode: OperationMode) -> String {
    switch mode {
    case .alertOnRisk: "Quiet"
    case .alert: "Alert"
    case .silentAllow: "Allow unknown"
    case .silentDeny: "Deny unknown"
    }
  }

  /// One line on what `mode` is meant to do, and that this build does not enforce it yet: the
  /// development extension drops only by a deny rule and allows and logs the rest, whatever the
  /// mode.
  public static func line(_ mode: OperationMode) -> String {
    let does =
      switch mode {
      case .alertOnRisk:
        "Quiet: apps you can trust connect without asking; Tiny Bouncer asks only about "
          + "unsigned or untrusted code. Everything is listed in Activity."
      case .alert: "Ask about every new connection."
      case .silentAllow: "Meant to allow a connection no rule covers."
      case .silentDeny: "Meant to deny a connection no rule covers."
      }
    return does + " " + ProposalWords.modeNote
  }
}

/// The filter's state as the menu-bar item shows it, from what the extension reported.
public enum FilterWords {
  /// "1 minute" or "30 minutes".
  public static func minutes(_ minutes: Int) -> String {
    minutes == 1 ? "1 minute" : "\(minutes) minutes"
  }

  /// When the pause ends; nil when it is not paused, or that is not known.
  public static func pausedUntil(_ filter: Open<FilterState>?) -> Date? {
    if case .known(.paused(let until)) = filter { until } else { nil }
  }

  /// Whether a pause may be offered: only while it runs.
  public static func canPause(_ filter: Open<FilterState>?) -> Bool {
    filter == .known(.running)
  }

  /// A few words for the row; the view adds a pause's end.
  public static func state(_ filter: Open<FilterState>?) -> String {
    switch filter {
    case .known(.running): "Running"
    case .known(.paused): "Paused"
    case .known(.off): "Off"
    case .unknown, nil: "Not known"
    }
  }

  /// What a pause means for this build: the extension records it, and its filter does not follow
  /// it yet.
  public static let notEnforced =
    "Pausing allows every connection once rules are enforced; this build's filter does not follow"
    + " it yet."
}

extension ControlSession {
  /// Makes `change`: a dry run first, then, unless the service called it tightening, the owner's
  /// confirmation (`confirm`, which must fail closed), and only then the call itself. Nothing is
  /// sent after the dry run when the owner does not confirm. Two calls of the same kind, as
  /// approving reads the proposal first.
  public func make(
    _ change: PersonChange, confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> DecisionOutcome {
    let dry: ChangeOutcome
    switch await call({ client in try await change.send(client, dryRun: true) }) {
    case .success(let outcome): dry = outcome
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not changed. " + ControlErrorText.sentence(error))
    }
    guard dry.status == .known(.wouldApply) else {
      return DecisionOutcome(
        succeeded: false,
        message: "Not changed: the extension would not make it for this app at once.")
    }
    if dry.effect != .known(.tightening), await !confirm(change.reason) {
      return DecisionOutcome(
        succeeded: false,
        message: "Not changed: the system did not confirm it is you, so nothing was sent.")
    }
    switch await call({ client in try await change.send(client, dryRun: false) }) {
    case .success(let outcome) where outcome.status == .known(.applied):
      return DecisionOutcome(succeeded: true, message: change.doneSentence)
    case .success:
      return DecisionOutcome(
        succeeded: false,
        message: "The extension did not make it at once; the status shows where things stand.")
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not changed. " + ControlErrorText.sentence(error))
    }
  }
}
