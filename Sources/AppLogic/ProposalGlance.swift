import Foundation

/// The waiting proposals at a glance, for the section above the window's tabs: how many wait, and
/// the newest in short.
public struct ProposalGlance: Hashable, Sendable {
  /// How many proposals wait; 0 also when they were not read.
  public let count: Int
  /// The newest waiting proposal in short; nil when none waits.
  public let newest: ProposalBrief?
  /// Every waiting proposal in short, newest first.
  public let all: [ProposalBrief]

  /// - Parameter board: The proposals as last read; nil when they were not read.
  public init(_ board: ProposalBoard?) {
    all = board?.pending.map(ProposalBrief.init) ?? []
    count = all.count
    newest = all.first
  }

  /// How many wait, in the app's words; nil when none does.
  public var headline: String? {
    switch count {
    case 0: nil
    case 1: "1 proposal waits for your decision"
    default: "\(count) proposals wait for your decision"
    }
  }

  /// The Dock icon's badge: the number waiting, or nil for none, or when they could not be read.
  public var badge: String? {
    count == 0 ? nil : String(count)
  }

  /// The Proposals tab's label, with the number waiting when any does.
  public var tabTitle: String {
    count == 0 ? "Proposals" : "Proposals (\(count))"
  }
}

/// One waiting proposal in short: what it would change and who asked, as the extension verified
/// it. What the requester only claimed and its reason are left to the full card.
///
/// A proposal of one change can be approved from the short form, since it shows every field that
/// change acts on, whole, as the full card does. One of several changes, or one that cannot be
/// approved, shows only its summary and is decided from the Proposals tab.
public struct ProposalBrief: Identifiable, Hashable, Sendable {
  public let id: UUID
  /// The changes in the app's words, such as "1 change: add a rule".
  public let summary: String
  /// The one change's heading, such as "Add a rule"; nil for several changes.
  public let title: String?
  /// What the one change acts on, escaped; empty for several changes.
  public let fields: [DetailField]
  /// What the person should know about the one change, in the app's words; nil when nothing.
  public let note: String?
  /// Who asked, as the extension verified it: the name it records, and the kind when known.
  public let verified: [DetailField]
  public let expiresAt: Date
  /// How long what it allows lasts, when it ends by itself.
  public let timeLimit: TimeLimit?
  /// Whether Approve… may be offered beside the short form.
  public let canApproveHere: Bool

  public init(_ card: ProposalCard) {
    id = card.id
    summary = card.summary
    expiresAt = card.expiresAt
    timeLimit = card.timeLimit
    verified = card.verified.filter { $0.label == "Name" || $0.label == "Kind" }
    if card.changes.count == 1, let change = card.changes.first {
      title = change.title
      // Notes are the requester's words about the rule and decide no traffic.
      fields = change.fields.filter { $0.label != "Notes" && $0.label != "New notes" }
      note = change.note
      canApproveHere = card.approvalBlocked == nil
    } else {
      title = nil
      fields = []
      note = nil
      canApproveHere = false
    }
  }
}

/// The tab the window shows.
public enum WindowTab: Hashable, Sendable, CaseIterable {
  case setup, status, proposals, rules, recentFlows
}

/// Which tab the window opens on: Proposals when, after it opened, the proposals were read and
/// setup is known, and then any wait and setup is complete; otherwise it stays where it is.
/// Decided once per opening, so a later read never moves a person off the tab they chose; not
/// decided while the proposals were not read or setup is still being looked up, since at launch
/// the extension often answers before the system says whether the filter is on.
public struct WindowOpening: Hashable, Sendable {
  public private(set) var decided = false

  public init() {}

  /// The proposals were read, or setup changed; `waiting` is nil when the proposals were not
  /// read. Returns the tab to switch to, at most once.
  public mutating func read(waiting: Int?, setup: SetupProgress) -> WindowTab? {
    guard !decided, let waiting, setup.isKnown else { return nil }
    decided = true
    return waiting > 0 && setup.isComplete ? .proposals : nil
  }

  /// The window opened again: the next read decides again.
  public mutating func reopened() {
    decided = false
  }
}

extension SetupProgress {
  /// Whether every first-run step is done: the extension approved, filtering allowed, the filter
  /// on and kept.
  public var isComplete: Bool {
    steps.allSatisfy { $0.status == .done }
  }

  /// Whether the system has said where the extension and the filter stand.
  public var isKnown: Bool {
    extensionState != .unknown && filter != .unknown
  }
}
