import ExtensionLogic
import Foundation

/// The counters the menu-bar item shows in one row: connections allowed and dropped since the
/// extension started, from its recent-flows counters, and the number of rules, from `listRules`.
/// A counter that was not read is left out, never shown as zero. The extension counts no
/// would-drop (shadow) verdicts yet, so there is none.
public struct FlowTally: Hashable, Sendable {
  public struct Item: Hashable, Sendable {
    /// The app's word, such as "Allowed".
    public let label: String
    public let value: Int
    /// The count short enough for a narrow column, such as "262K" or "1.2M", in the locale's
    /// own compact notation.
    public let compact: String
    /// The whole count in the locale's digits, for the tooltip and the accessibility label.
    public let exact: String

    init(label: String, value: Int, locale: Locale) {
      self.label = label
      self.value = value
      compact = value.formatted(.number.notation(.compactName).locale(locale))
      exact = value.formatted(.number.locale(locale))
    }
  }

  public let items: [Item]
  /// Over what period the counters run, such as "since 21:15"; nil when the extension did not
  /// say when it began counting (an older one) or the counters were not read.
  public let period: String?

  /// - Parameters:
  ///   - counters: The extension's flow counters, nil when they were not read.
  ///   - rules: How many rules the extension holds, nil when they were not read.
  ///   - now: The time, to tell today from yesterday in the period.
  ///   - calendar: The calendar and time zone the period is worded in.
  ///   - locale: Words the numbers and the times.
  public init(
    counters: FlowCounters?, rules: Int?, now: Date = Date(), calendar: Calendar = .current,
    locale: Locale = .current
  ) {
    var items: [Item] = []
    if let counters {
      // Every flow is allowed or dropped (`FlowVerdict`).
      items.append(
        Item(
          label: "Allowed", value: max(0, counters.flowsSeen - counters.flowsDropped),
          locale: locale))
      items.append(Item(label: "Dropped", value: counters.flowsDropped, locale: locale))
    }
    if let rules { items.append(Item(label: "Rules", value: rules, locale: locale)) }
    self.items = items
    period = counters?.countingSince.map {
      Self.period(since: $0, now: now, calendar: calendar, locale: locale)
    }
  }

  /// "since 21:15" today, "since yesterday 21:15" the day before, "since 9 Dec" earlier. A start
  /// in the future (a clock that moved) is worded as today.
  public static func period(
    since start: Date, now: Date, calendar: Calendar, locale: Locale
  ) -> String {
    var time = Date.FormatStyle(
      date: .omitted, time: .shortened, locale: locale, calendar: calendar)
    time.timeZone = calendar.timeZone
    let clock = start.formatted(time)
    let days =
      calendar.dateComponents(
        [.day], from: calendar.startOfDay(for: start), to: calendar.startOfDay(for: now)
      ).day ?? 0
    switch days {
    case ...0: return "since \(clock)"
    case 1: return "since yesterday \(clock)"
    default:
      var date = Date.FormatStyle(locale: locale, calendar: calendar).day().month(.abbreviated)
      date.timeZone = calendar.timeZone
      return "since \(start.formatted(date))"
    }
  }
}
