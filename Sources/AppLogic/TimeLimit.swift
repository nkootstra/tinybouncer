import ControlAPI
import Foundation
import TinyBouncerCore

/// How long what a proposal allows lasts, when it holds a single change that ends by itself: a
/// rule with a limited lifetime, or a pause. A time-limited allowance is the common, low-risk
/// case, so the app shows it where it is seen first. Nil for a proposal of several changes, or
/// one whose change lasts until someone undoes it.
public enum TimeLimit: Hashable, Sendable {
  case until(Date)
  case untilQuit
  case untilLogout
  /// A pause, which starts when a person approves it.
  case pause(minutes: Int)

  /// The limit of `changes`, as above.
  public init?(_ changes: [Open<PolicyChange>]) {
    guard changes.count == 1, case .known(let change) = changes[0] else { return nil }
    let lifetime: RuleLifetime?
    switch change {
    case .addRule(let rule): lifetime = rule.lifetime
    case .updateRule(_, _, let set): lifetime = set.lifetime
    case .pauseFilter(let minutes):
      self = .pause(minutes: minutes)
      return
    default: lifetime = nil
    }
    switch lifetime {
    case .until(let date): self = .until(date)
    case .untilQuit: self = .untilQuit
    case .untilLogout: self = .untilLogout
    case .forever, nil: return nil
    }
  }

  /// The limit in the app's words, such as "Until 14:30 today": the day as today, tomorrow or
  /// the date, and the time in 24 hours, in `calendar`'s time zone.
  public func words(now: Date, calendar: Calendar) -> String {
    switch self {
    case .untilQuit: return "Until the program quits"
    case .untilLogout: return "Until you log out"
    case .pause(let minutes):
      return minutes == 1 ? "For 1 minute from approval" : "For \(minutes) minutes from approval"
    case .until(let end):
      let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: end)
      let time = String(format: "%02d:%02d", parts.hour ?? 0, parts.minute ?? 0)
      if end <= now { return "Until \(time), already passed" }
      if calendar.isDate(end, inSameDayAs: now) { return "Until \(time) today" }
      if let tomorrow = calendar.date(byAdding: .day, value: 1, to: now),
        calendar.isDate(end, inSameDayAs: tomorrow)
      {
        return "Until \(time) tomorrow"
      }
      let date = String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
      return "Until \(date) \(time)"
    }
  }
}
