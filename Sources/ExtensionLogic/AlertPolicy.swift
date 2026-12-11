import Foundation
import TinyBouncerCore

/// How long and how many flows the filter holds for a person's answer, and what a flow gets when
/// nobody answers.
public enum AlertPolicy {
  /// The longest a TCP flow waits. The system holds a TCP flow for as long as it is asked to, but
  /// the program's own connect timeout is not far beyond this.
  public static let tcpWait: Duration = .seconds(30)
  /// The longest any other flow waits. The system drops a UDP flow held for 10 seconds, so the
  /// answer must come well before.
  public static let udpWait: Duration = .seconds(8)
  /// The most flows held for answers at once, apart from those held for a lookup
  /// (`FlowPause.capacity`), so alerts cannot starve those.
  public static let capacity = 128
  /// What a flow gets when nobody answers in time: it goes through, and the line says so
  /// (`PolicyReason.noAnswer`). One constant, so a later release can flip it.
  public static let onNoAnswer: FlowVerdict = .allow

  /// How long a flow of `socketProtocol` (6 for TCP, 17 for UDP) waits.
  public static func wait(for socketProtocol: Int32) -> Duration {
    socketProtocol == 6 ? tcpWait : udpWait
  }
}

/// What to do with a flow whose rules said `ask`, decided from facts alone.
public enum AskDecision: Hashable, Sendable {
  /// The rules did not say ask.
  case notAsked
  /// Shadow stage: nothing is held; the line records what would have been asked.
  case wouldAsk
  /// Hold the flow and put a question to the person.
  case hold
  /// Let the flow through unasked, for this reason.
  case unasked(PolicyReason)

  /// Holds only when the rules asked (`reason == .ask`, so not an ask rule that the mode
  /// overrode), the stage is `enforce`, an app is connected to answer, the flow can be resumed
  /// and its program is identified: an answer is a rule for that program, and a program with
  /// neither code ID nor path cannot be named.
  public static func decide(
    _ outcome: PolicyOutcome, appConnected: Bool, canResume: Bool, identified: Bool
  ) -> AskDecision {
    guard outcome.verdict == .ask, outcome.reason == .ask else { return .notAsked }
    guard outcome.stage == .enforce else { return .wouldAsk }
    guard appConnected else { return .unasked(.noAppToAsk) }
    guard canResume, identified else { return .unasked(.askNotHeld) }
    return .hold
  }
}

extension PolicyOutcome {
  /// The outcome of a flow the person answered: the verdict they gave, and the rule behind it if
  /// the answer made one.
  public static func answered(_ verdict: AlertVerdict, rule: UUID?) -> PolicyOutcome {
    PolicyOutcome(
      verdict: verdict == .allow ? .allow : .deny, ruleID: rule,
      reason: verdict == .allow ? .answeredAllow : .answeredDeny, stage: .enforce,
      drops: verdict == .deny)
  }

  /// The same outcome with another reason, for a flow that was to be asked and was not.
  public func with(reason: PolicyReason) -> PolicyOutcome {
    var copy = self
    copy.reason = reason
    return copy
  }
}
