import AppLogic
import ExtensionLogic
import Foundation
import Testing

private func counters(seen: Int, dropped: Int) -> FlowCounters {
  var counters = FlowCounters()
  counters.flowsSeen = seen
  counters.flowsDropped = dropped
  return counters
}

/// Allowed is what was seen and not dropped; what was not read is left out, never zero.
@Test(
  arguments: [
    (counters(seen: 120, dropped: 7), 3, ["Allowed 113", "Dropped 7", "Rules 3"]),
    (counters(seen: 0, dropped: 0), 0, ["Allowed 0", "Dropped 0", "Rules 0"]),
    (nil, 5, ["Rules 5"]),
    (counters(seen: 4, dropped: 1), nil, ["Allowed 3", "Dropped 1"]),
    (nil, nil, []),
  ] as [(FlowCounters?, Int?, [String])])
func onlyWhatWasReadIsCounted(read: FlowCounters?, rules: Int?, shown: [String]) {
  let tally = FlowTally(counters: read, rules: rules)
  #expect(tally.items.map { "\($0.label) \($0.value)" } == shown)
}

private let english = Locale(identifier: "en_US")
private let british = Locale(identifier: "en_GB")
private let dutch = Locale(identifier: "nl_NL")

private func utc() -> Calendar {
  var calendar = Calendar(identifier: .gregorian)
  calendar.timeZone = TimeZone(identifier: "UTC")!
  return calendar
}

/// Counts that grow without bound stay short in the column and whole in the tooltip.
@Test(
  arguments: [
    (0, "0", "0"),
    (999, "999", "999"),
    (1_000, "1K", "1,000"),
    (12_345, "12K", "12,345"),
    (262_117, "262K", "262,117"),
    (1_234_567, "1.2M", "1,234,567"),
    (Int.max, "9,223,372T", "9,223,372,036,854,775,807"),
  ] as [(Int, String, String)])
func countsAreCompactAndExact(count: Int, compact: String, exact: String) {
  let tally = FlowTally(counters: counters(seen: count, dropped: 0), rules: nil, locale: english)
  let allowed = tally.items[0]
  #expect(allowed.compact == compact)
  #expect(allowed.exact == exact)
}

@Test func compactCountsFollowTheLocale() {
  let tally = FlowTally(counters: counters(seen: 1_234_567, dropped: 0), rules: nil, locale: dutch)
  #expect(tally.items[0].exact == "1.234.567")
  #expect(tally.items[0].compact == "1,2\u{A0}mln.")
}

/// The period says from when the counters run, in the reader's own day words.
@Test(
  arguments: [
    (1_800_000_000.0 - 3_600, "since 7:00"),  // same day
    (1_800_000_000.0 - 86_400, "since yesterday 8:00"),
    (1_800_000_000.0 - 3 * 86_400, "since 12 Jan"),
    (1_800_000_000.0 + 3_600, "since 9:00"),  // ahead of the clock: today
  ] as [(Double, String)])
func periodNamesTheStart(start: Double, words: String) {
  let now = Date(timeIntervalSince1970: 1_800_000_000)
  let period = FlowTally.period(
    since: Date(timeIntervalSince1970: start), now: now, calendar: utc(), locale: british)
  #expect(period == words)
}

@Test func noStartMeansNoPeriod() {
  #expect(FlowTally(counters: counters(seen: 1, dropped: 0), rules: 1).period == nil)
  #expect(FlowTally(counters: nil, rules: 1).period == nil)
  var read = counters(seen: 1, dropped: 0)
  read.countingSince = Date(timeIntervalSince1970: 1_800_000_000)
  #expect(
    FlowTally(
      counters: read, rules: nil, now: Date(timeIntervalSince1970: 1_800_000_060), calendar: utc(),
      locale: british
    ).period == "since 8:00")
}
