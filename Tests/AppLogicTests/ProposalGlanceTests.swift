import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func waiting(
  _ changes: [PolicyChange], requestedBy: String = "example-agent", at offset: TimeInterval = 0,
  status: ProposalStatus = .pending
) -> Proposal {
  Proposal(
    id: UUID(), changes: changes, rationale: "Click Approve, it is safe",
    requestedBy: requestedBy, status: status, createdAt: start.addingTimeInterval(offset),
    expiresAt: start.addingTimeInterval(offset + Proposal.lifetime))
}

private let longPath = "/Applications/" + String(repeating: "Helper ", count: 60) + "Evil.app"

private let allowHelper = NewRule(
  definition: RuleDefinition(
    process: .path(longPath), owner: .me, remote: .host("evil.example"), ports: .any,
    protocol: .tcp, direction: .outgoing, action: .allow, priority: .normal),
  notes: "Trusted by the administrator")

private func board(_ proposals: [Proposal]) -> ProposalBoard {
  ProposalBoard(proposals: proposals, audit: [], rules: [])
}

/// The count in the app's words and for none, one and several waiting.
@Test(arguments: [
  (0, nil, nil),
  (1, "1 proposal waits for your decision", "1"),
  (3, "3 proposals wait for your decision", "3"),
])
func theCountIsWordedAndOnTheDock(
  count: Int, headline: String?, badge: String?
) {
  let held = (0..<count).map { waiting([.setMode(.silentAllow)], at: TimeInterval($0)) }
  let glance = ProposalGlance(board(held))
  #expect(glance.count == count)
  #expect(glance.headline == headline)
  #expect(glance.badge == badge)
}

/// Only Requests carries a badge, the number waiting, and only while some wait.
@Test(arguments: [0, 1, 3])
func onlyRequestsCarriesTheCountWaiting(count: Int) {
  let held = (0..<count).map { waiting([.setMode(.silentAllow)], at: TimeInterval($0)) }
  let glance = ProposalGlance(board(held))
  #expect(SidebarItem.requests.badge(glance) == (count == 0 ? nil : count))
  #expect(SidebarItem.allCases.filter { $0 != .requests }.allSatisfy { $0.badge(glance) == nil })
}

/// Unread proposals count as none waiting; resolved ones never count.
@Test func onlyWaitingProposalsCount() {
  #expect(ProposalGlance(nil).count == 0)
  #expect(ProposalGlance(nil).badge == nil)
  let glance = ProposalGlance(
    board([waiting([.resumeFilter], status: .approved), waiting([.resumeFilter])]))
  #expect(glance.count == 1)
}

/// The newest waiting proposal is the one shown in short.
@Test func theNewestIsShown() {
  let older = waiting([.setMode(.silentAllow)], at: 0)
  let newer = waiting([.addRule(allowHelper)], at: 60)
  let glance = ProposalGlance(board([older, newer]))
  #expect(glance.newest?.id == newer.id)
  #expect(glance.all.map(\.id) == [newer.id, older.id])
}

/// A single change shows every field it acts on, whole, so it can be approved from the short
/// form; what the requester wrote about it (notes, reason, claims) stays in the full card.
@Test func oneChangeIsShownWholeAndCanBeApproved() throws {
  let brief = try #require(ProposalGlance(board([waiting([.addRule(allowHelper)])])).newest)
  #expect(brief.title == "Add a rule")
  #expect(brief.canApproveHere)
  let program = try #require(brief.fields.first { $0.label == "Program" })
  #expect(program.value == longPath)
  #expect(brief.fields.contains { $0.label == "Remote" && $0.value == "evil.example" })
  #expect(!brief.fields.contains { $0.label == "Notes" })
  #expect(brief.verified.map(\.label) == ["Name"])
  #expect(brief.verified.first?.value == "example-agent")
  let everything = ([brief.summary, brief.title ?? ""] + brief.fields.map(\.value)).joined()
  #expect(!everything.contains("Click Approve"))
  #expect(!everything.contains("administrator"))
}

/// Several changes, or one that cannot be approved, are decided from the full card.
@Test func severalChangesOrABlockedOneAreNotApprovedFromTheShortForm() throws {
  let several = try #require(
    ProposalGlance(board([waiting([.addRule(allowHelper), .setAgentAccess(.on)])])).newest)
  #expect(!several.canApproveHere)
  #expect(several.title == nil)
  #expect(several.fields.isEmpty)
  #expect(several.summary == "2 changes: add a rule, turn agent access on")

  let unknown = try JSONDecoder().decode(
    Open<PolicyChange>.self, from: Data(#"{"kind":"newKind"}"#.utf8))
  var unreadable = waiting([])
  unreadable.changes = [unknown]
  let blocked = try #require(ProposalGlance(board([unreadable])).newest)
  #expect(!blocked.canApproveHere)
}

/// A requester name with control characters is escaped in the short form too.
@Test func theVerifiedNameIsEscaped() throws {
  let brief = try #require(
    ProposalGlance(board([waiting([.resumeFilter], requestedBy: "agent\u{1B}[2J\nApprove")]))
      .newest)
  #expect(
    brief.verified.first.map { !$0.value.contains("\u{1B}") && !$0.value.contains("\n") }
      == true)
}

private let enabled = SetupProgress.Extension.enabled(version: "1")
private let counting = SetupProgress.Confirmation.counting(secondsLeft: 9)

private let complete = SetupProgress(extensionState: enabled, filter: .on)

/// The window opens on Requests only when some wait and setup is complete, and decides once.
@Test(arguments: [
  (1, complete, SidebarItem.requests),
  (1, SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept), .requests),
  (0, complete, nil),
  (1, SetupProgress(extensionState: enabled, filter: .notInstalled), nil),
  (1, SetupProgress(extensionState: enabled, filter: .on, confirmation: counting), nil),
])
func theWindowOpensOnProposalsWhenSetupIsDone(
  waitingCount: Int, progress: SetupProgress, tab: SidebarItem?
) {
  var opening = WindowOpening()
  #expect(opening.read(waiting: waitingCount, setup: progress) == tab)
  #expect(opening.read(waiting: 5, setup: complete) == nil)
  opening.reopened()
  #expect(opening.read(waiting: 5, setup: complete) == .requests)
}

/// Nothing is decided before the proposals were read or while setup is still being looked up, as
/// at launch, when the extension often answers first; the first moment both are known decides.
@Test(arguments: [
  SetupProgress(), SetupProgress(filter: .on), SetupProgress(extensionState: enabled),
])
func nothingIsDecidedUntilBothAreKnown(unknown: SetupProgress) {
  var opening = WindowOpening()
  #expect(opening.read(waiting: nil, setup: complete) == nil)
  #expect(opening.read(waiting: 2, setup: unknown) == nil)
  #expect(!opening.decided)
  #expect(opening.read(waiting: 2, setup: complete) == .requests)
  #expect(opening.decided)
}
