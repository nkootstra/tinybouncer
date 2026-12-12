import AppLogic
import ControlAPI
import Foundation
import Testing

private func card(_ status: ProposalStatus, resolvedAt: Date?) -> ProposalCard {
  let proposal = Proposal(
    id: UUID(), changes: [.setMode(.alert)], rationale: "", requestedBy: "agent", status: status,
    createdAt: Date(timeIntervalSince1970: 1_800_000_000),
    expiresAt: Date(timeIntervalSince1970: 1_800_086_400),
    resolvedBy: resolvedAt == nil ? nil : "person", resolvedAt: resolvedAt)
  return ProposalCard(proposal, filing: nil, rules: [])
}

@Test func requestsSayNothingWaitsAndWhenTheLastWasSettled() {
  let at = Date(timeIntervalSince1970: 1_800_001_000)
  let on = EmptyState.requests(
    agentAccessOn: true, lastResolved: card(.approved, resolvedAt: at), mcpAvailable: true)
  #expect(on.title == "No requests waiting")
  #expect(on.sentence.contains("approved on"))
  #expect(on.date == at)
  #expect(on.actions == [.openActivity])

  let never = EmptyState.requests(agentAccessOn: true, lastResolved: nil, mcpAvailable: true)
  #expect(never.date == nil && !never.sentence.contains("last one"))

  let unrecorded = EmptyState.requests(
    agentAccessOn: nil, lastResolved: card(.rejected, resolvedAt: nil), mcpAvailable: true)
  #expect(unrecorded.sentence.hasSuffix("rejected.") && unrecorded.date == nil)
}

@Test func requestsWithAgentAccessOffPointToTheSwitchAndTheSetup() {
  let off = EmptyState.requests(agentAccessOn: false, lastResolved: nil, mcpAvailable: true)
  #expect(off.actions == [.openOverview, .copyMCPSetup])
  #expect(off.sentence.contains("Agent access is off"))
  let none = EmptyState.requests(agentAccessOn: false, lastResolved: nil, mcpAvailable: false)
  #expect(none.actions == [.openOverview] && !none.sentence.contains("copy"))
}

private let activityCases: [(Int, Int, Bool, Int, String?, [EmptyState.Action])] = [
  (5, 3, false, 0, nil, []),
  (5, 3, true, 2, nil, []),
  (0, 0, false, 0, "No flows to show", [.refresh]),
  (4, 0, true, 0, "No flow matches the filter", [.clearFilter]),
  (4, 0, false, 2, "Every flow is from a hidden app", [.showHidden]),
  (4, 0, true, 2, "Nothing matches", [.clearFilter, .showHidden]),
]

@Test(arguments: activityCases)
func activityTellsEmptyFilteredAndHiddenApart(
  total: Int, visible: Int, filtering: Bool, hidden: Int, title: String?,
  actions: [EmptyState.Action]
) {
  let state = EmptyState.activity(
    total: total, visible: visible, filtering: filtering, hidden: hidden)
  #expect(state?.title == title)
  #expect(state?.actions ?? [] == actions)
}

@Test func rulesSayBuiltInRulesStillApply() {
  #expect(EmptyState.rules(own: 1, builtIn: 4) == nil)
  let some = EmptyState.rules(own: 0, builtIn: 4)
  #expect(some?.sentence.contains("4 built-in rules still apply") == true)
  #expect(some?.sentence.contains("right-click a flow in Activity") == true)
  #expect(some?.actions == [.openActivity])
  #expect(EmptyState.rules(own: 0, builtIn: 1)?.sentence.contains("1 built-in rule still") == true)
  #expect(EmptyState.rules(own: 0, builtIn: 0)?.sentence.hasPrefix("No rule applies") == true)
}

@Test func overviewGivesTheReasonAndTheFix() {
  let serving = SetupProgress(extensionState: .enabled(version: "1"), filter: .on)
  let notServing = SetupProgress()
  func state(_ s: ConnectionState, _ p: SetupProgress, gaveUp: Bool = true, setup: Bool = true)
    -> EmptyState?
  {
    EmptyState.overview(
      ConnectionWords(s, setup: p, gaveUp: gaveUp), state: s, showingSetup: setup)
  }
  #expect(state(.connected, serving) == nil)
  #expect(state(.checking, notServing) == nil)
  #expect(state(.notReached, notServing)?.actions == [.openSetup, .refresh])
  #expect(state(.notReached, notServing, setup: false)?.actions == [.refresh])
  #expect(state(.notThisBuild, notServing)?.actions == [])
  #expect(state(.refused, notServing)?.title == ConnectionState.refused.headline)
  let stale = SetupProgress(
    extensionState: .enabled(version: "1"), filter: .on, olderCopyWaiting: true)
  #expect(state(.notReached, stale)?.title == StaleDoor.headline)
  #expect(state(.notReached, stale)?.actions == [])
}

/// Every problem line the app words ends in what to do, not only in what is wrong.
@Test func problemStatesNameTheirAction() {
  #expect(ConnectionState.notThisBuild.detail?.contains("Open the signed") == true)
  #expect(ConnectionState.notReached.detail?.contains("Refresh") == true)
  #expect(StaleDoor.headline.hasPrefix("Restart"))
}
