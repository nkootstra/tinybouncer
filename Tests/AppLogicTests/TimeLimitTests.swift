import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private func rule(_ lifetime: RuleLifetime) -> NewRule {
  NewRule(
    definition: RuleDefinition(
      process: .path("/usr/bin/example"), owner: .me, remote: .host("updates.example.org"),
      ports: .any, protocol: .tcp, direction: .outgoing, action: .allow, priority: .normal),
    lifetime: lifetime)
}

private let end = Date(timeIntervalSince1970: 1_800_000_000)

/// Only a proposal of one change that ends by itself has a limit; several changes never do, so
/// a timed rule beside a lasting change is not shown as time-limited.
@Test(
  arguments: [
    ([PolicyChange.addRule(rule(.until(end)))], TimeLimit.until(end)),
    ([.addRule(rule(.untilQuit))], .untilQuit),
    ([.addRule(rule(.untilLogout))], .untilLogout),
    ([.addRule(rule(.forever))], nil),
    ([.pauseFilter(minutes: 30)], .pause(minutes: 30)),
    ([.updateRule(id: UUID(), ifRevision: 1, set: RuleUpdate(lifetime: .until(end)))], .until(end)),
    ([.updateRule(id: UUID(), ifRevision: 1, set: RuleUpdate(enabled: true))], nil),
    ([.setMode(.silentAllow)], nil),
    ([.setAgentAccess(.on)], nil),
    ([.addRule(rule(.until(end))), .addRule(rule(.forever))], nil),
    ([.addRule(rule(.until(end))), .setAgentAccess(.on)], nil),
    ([], nil),
  ] as [([PolicyChange], TimeLimit?)])
func onlyASingleChangeThatEndsHasALimit(changes: [PolicyChange], limit: TimeLimit?) {
  #expect(TimeLimit(changes.map(Open.known)) == limit)
}

private var utc: Calendar {
  var calendar = Calendar(identifier: .gregorian)
  calendar.timeZone = TimeZone(identifier: "UTC")!
  return calendar
}

/// 2027-01-15 08:00 UTC, the "now" of the wording table.
private let now = Date(timeIntervalSince1970: 1_800_000_000)

/// The limit in the app's words: today, tomorrow or the date, the time in 24 hours.
@Test(arguments: [
  (TimeLimit.until(now.addingTimeInterval(6.5 * 3_600)), "Until 14:30 today"),
  (.until(now.addingTimeInterval(25 * 3_600)), "Until 09:00 tomorrow"),
  (.until(now.addingTimeInterval(3 * 86_400)), "Until \(day(3)) 08:00"),
  (.until(now.addingTimeInterval(-60)), "Until 07:59, already passed"),
  (.untilQuit, "Until the program quits"),
  (.untilLogout, "Until you log out"),
  (.pause(minutes: 1), "For 1 minute from approval"),
  (.pause(minutes: 30), "For 30 minutes from approval"),
])
func theLimitIsWordedPlainly(limit: TimeLimit, words: String) {
  #expect(limit.words(now: now, calendar: utc) == words)
}

private func day(_ offset: Int) -> String {
  let parts = utc.dateComponents(
    [.year, .month, .day], from: now.addingTimeInterval(TimeInterval(offset) * 86_400))
  return String(format: "%04d-%02d-%02d", parts.year!, parts.month!, parts.day!)
}

/// The card and its short form carry the limit.
@Test func theShortFormCarriesTheLimit() throws {
  let proposal = Proposal(
    id: UUID(), changes: [.addRule(rule(.until(end)))], rationale: "", requestedBy: "agent",
    status: .pending, createdAt: end, expiresAt: end.addingTimeInterval(Proposal.lifetime))
  let glance = ProposalGlance(ProposalBoard(proposals: [proposal], audit: [], rules: []))
  #expect(try #require(glance.newest).timeLimit == .until(end))
}
