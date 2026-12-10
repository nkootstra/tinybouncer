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
    }
  }

  /// What came of it when it was made, in the app's words.
  var doneSentence: String {
    switch self {
    case .setMode(let mode): "The mode is \(ModeWords.title(mode).lowercased()) now."
    case .pause(let minutes): "The filter is paused for \(FilterWords.minutes(minutes))."
    case .resume: "The filter runs again."
    }
  }

  fileprivate func send(_ client: ControlClient, dryRun: Bool) async throws(ControlError)
    -> ChangeOutcome
  {
    switch self {
    case .setMode(let mode): try await client.setMode(mode, dryRun: dryRun)
    case .pause(let minutes): try await client.pauseFilter(minutes: minutes, dryRun: dryRun)
    case .resume: try await client.resumeFilter(dryRun: dryRun)
    }
  }
}

/// The modes as the app's control shows them, in plain words, and what each does.
public enum ModeWords {
  /// The modes the service has, in the control's order.
  public static let all: [OperationMode] = [.alert, .silentAllow, .silentDeny]

  /// The segment's title.
  public static func title(_ mode: OperationMode) -> String {
    switch mode {
    case .alert: "Ask"
    case .silentAllow: "Allow unknown"
    case .silentDeny: "Deny unknown"
    }
  }

  /// One line on what `mode` does, and that this build does not enforce it yet: the development
  /// extension drops one test hostname and allows the rest, whatever the mode.
  public static func line(_ mode: OperationMode) -> String {
    let does =
      switch mode {
      case .alert: "A connection no rule covers waits while you are asked."
      case .silentAllow: "A connection no rule covers is allowed without asking."
      case .silentDeny: "A connection no rule covers is denied without asking."
      }
    return does
      + " Not enforced by this build yet: its filter drops only example.com and its subdomains."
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
