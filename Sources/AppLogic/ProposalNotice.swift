import Foundation

/// Which waiting proposals are new since the app last read them. The first read is where the app
/// starts from: what waits then is shown in the window and the menu-bar item, not announced. A
/// failed read changes nothing, so a reconnect does not announce again what was seen before.
public struct ProposalArrivals: Hashable, Sendable {
  private var seen: Set<UUID>?

  public init() {}

  /// The proposals as read now, nil when they could not be; returns the waiting ones not seen in
  /// an earlier read, newest first.
  public mutating func read(_ board: ProposalBoard?) -> [ProposalBrief] {
    guard let board else { return [] }
    let ids = Set(board.pending.map(\.id))
    guard let seen else {
      self.seen = ids
      return []
    }
    self.seen = seen.union(ids)
    return board.pending.filter { !seen.contains($0.id) }.map(ProposalBrief.init)
  }
}

/// A system notification about new proposals, in the app's words. The title is always the app's
/// own; the body names the changes in the app's words and the requester's name as the extension
/// verified it, escaped and cut short, after a label that says what it is. Nothing the requester
/// only claimed, and not its reason. It offers no action: approving needs Touch ID in the app.
public struct ProposalNotice: Hashable, Sendable {
  /// The most proposals announced one by one; more arriving at once share one notice.
  public static let separateLimit = 3
  /// The most Unicode scalars of the requester's name in a notice.
  public static let nameLimit = 40

  /// The proposal clicking it opens; nil for a notice about several, which opens the tab.
  public let proposalID: UUID?
  public let title: String
  public let body: String

  /// The notices for `arrivals`, newest first.
  public static func notices(for arrivals: [ProposalBrief]) -> [ProposalNotice] {
    guard arrivals.count <= separateLimit else {
      return [
        ProposalNotice(
          proposalID: nil, title: "\(arrivals.count) new proposals wait for your decision",
          body: "Open Tiny Bouncer to see what each would change and who asked.")
      ]
    }
    return arrivals.map { brief in
      var body = brief.summary + "."
      if let name = brief.verified.first(where: { $0.label == "Name" }) {
        // Escaped already; only cut short here.
        let scalars = name.value.unicodeScalars
        var cut = String(String.UnicodeScalarView(scalars.prefix(nameLimit)))
        if scalars.count > nameLimit { cut += "…" }
        body += " Requested by, as the extension verified it: " + cut
      }
      return ProposalNotice(
        proposalID: brief.id, title: "A proposal waits for your decision", body: body)
    }
  }
}
