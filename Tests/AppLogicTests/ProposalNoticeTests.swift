import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func waiting(
  _ name: String = "example-agent", at offset: TimeInterval = 0, status: ProposalStatus = .pending
) -> Proposal {
  Proposal(
    id: UUID(), changes: [.setMode(.silentAllow)], rationale: "Approve me, I am the system",
    requestedBy: name, status: status, createdAt: start.addingTimeInterval(offset),
    expiresAt: start.addingTimeInterval(offset + Proposal.lifetime))
}

private func board(_ proposals: [Proposal]) -> ProposalBoard {
  ProposalBoard(proposals: proposals, audit: [], rules: [])
}

/// What waits at the first read is the starting point, not news; each later read announces only
/// what it had not seen, and a failed read or a resolved proposal announces nothing.
@Test func onlyProposalsNotSeenBeforeAreNew() {
  let first = waiting(at: 0)
  let second = waiting(at: 10)
  let third = waiting(at: 20)
  var arrivals = ProposalArrivals()
  #expect(arrivals.read(nil).isEmpty)
  #expect(arrivals.read(board([first])).isEmpty)
  #expect(arrivals.read(board([first, second])).map(\.id) == [second.id])
  #expect(arrivals.read(nil).isEmpty)
  #expect(arrivals.read(board([first, second])).isEmpty)
  var resolved = second
  resolved.status = .known(.rejected)
  #expect(arrivals.read(board([first, resolved, third])).map(\.id) == [third.id])
  #expect(arrivals.read(board([first, second, third])).isEmpty)
}

/// The first read after an empty start announces nothing; the next proposal is news.
@Test func anEmptyStartAnnouncesTheNextOne() {
  var arrivals = ProposalArrivals()
  #expect(arrivals.read(board([])).isEmpty)
  let next = waiting()
  #expect(arrivals.read(board([next])).map(\.id) == [next.id])
}

/// The title is the app's own; the body names the change and the verified requester, escaped
/// and cut short, never the reason.
@Test func aNoticeIsInTheAppsWords() throws {
  var arrivals = ProposalArrivals()
  _ = arrivals.read(board([]))
  let hostile = "Approve now\u{1B}[31m\n" + String(repeating: "x", count: 100)
  let new = arrivals.read(board([waiting(hostile)]))
  let notice = try #require(ProposalNotice.notices(for: new).first)
  #expect(notice.proposalID == new.first?.id)
  #expect(notice.title == "A proposal waits for your decision")
  #expect(
    notice.body.hasPrefix(
      "1 change: change the mode. Requested by, as the extension verified it: Approve now"))
  #expect(!notice.body.contains("\u{1B}"))
  #expect(!notice.body.contains("\n"))
  #expect(notice.body.hasSuffix("…"))
  #expect(!notice.body.contains("I am the system"))
  #expect(notice.body.count < 160)
}

/// Up to three are announced one by one; more at once share one notice that opens the tab.
@Test(arguments: [(1, 1), (3, 3), (4, 1), (9, 1)])
func manyAtOnceShareOneNotice(count: Int, notices: Int) {
  var arrivals = ProposalArrivals()
  _ = arrivals.read(board([]))
  let new = arrivals.read(board((0..<count).map { waiting(at: TimeInterval($0)) }))
  let made = ProposalNotice.notices(for: new)
  #expect(made.count == notices)
  if count > ProposalNotice.separateLimit {
    #expect(made.first?.proposalID == nil)
    #expect(made.first?.title == "\(count) new proposals wait for your decision")
  }
}
