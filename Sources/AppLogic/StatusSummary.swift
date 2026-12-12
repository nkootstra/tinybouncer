import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

/// Something wrong with the policy the extension serves, in the app's words: what it is, what it
/// means, and what the person can do.
public struct StatusProblem: Hashable, Sendable {
  public let title: String
  public let meaning: String
  public let remedy: String
}

/// What the extension reports in `getStatus`, as the Status tab shows it: the filter, the mode and
/// the rest as labelled values, and each problem said in plain words.
public struct StatusSummary: Hashable, Sendable {
  public let fields: [DetailField]
  /// The worst first: a saved policy that was not read, then anything else.
  public let problems: [StatusProblem]
  /// Whether the extension runs without its saved policy and refuses every change.
  public let isDegraded: Bool

  public init(_ status: FirewallStatus) {
    isDegraded = status.storeIssue != nil
    var fields = [
      DetailField("Filter", Self.filter(status.filter)),
      DetailField(
        "Mode",
        status.mode.shown { ProposalWords.mode($0) }, limit: 200),
      DetailField("In this build", ProposalWords.modeNote),
    ]
    if let profile = status.activeProfile { fields.append(DetailField("Profile", profile)) }
    fields.append(DetailField("Release", status.productVersion))
    self.fields = fields

    var problems: [StatusProblem] = []
    if let issue = status.storeIssue { problems.append(Self.degraded(issue)) }
    if status.auditIssue != nil {
      problems.append(
        StatusProblem(
          title: "Some audit log entries cannot be read",
          meaning: "The rules, proposals and settings were read and are in force. The entries that"
            + " cannot be read are left out of the log, and new ones are recorded as before.",
          remedy: "Nothing needs doing for the policy to work; the log says how many it skipped."))
    }
    if status.storeIssue == nil, case .known(.needsUserApproval) = status.extensionHealth {
      problems.append(
        StatusProblem(
          title: "The extension waits for approval",
          meaning: "It is installed, and macOS has not allowed it to run yet.",
          remedy: "Open System Settings to approve it; the steps are under Setup."))
    }
    self.problems = problems
  }

  /// The filter state in a few words.
  static func filter(_ filter: Open<FilterState>) -> String {
    switch filter {
    case .known(.running): "Running"
    case .known(.off): "Off"
    case .known(.paused(let until)):
      "Paused until \(until.formatted(date: .omitted, time: .shortened)): every connection is"
        + " allowed until then. Resume to filter again"
    case .unknown: filter.shown { _ in "" }
    }
  }

  /// What a service that could not read its saved policy does, and what the person can do about
  /// it, which is never a change through the Control API: every change is refused then.
  static func degraded(_ issue: Open<StoreIssue>) -> StatusProblem {
    let remedy =
      switch issue {
      case .known(.newer):
        "A newer release of Tiny Bouncer wrote it. Install that release again; this one leaves the"
          + " file as it is."
      case .known(.notOurs):
        "The file belongs to another program. The extension leaves it as it is; nothing in this"
          + " app can repair it."
      case .known(.unreadable):
        "The file is damaged or holds something this release cannot read. The extension leaves it"
          + " as it was for a person to look at; the README says where it is."
      case .unknown:
        "The extension gave a reason this app does not know. Install the app and its extension"
          + " from the same release."
      }
    return StatusProblem(
      title: "The saved policy could not be read",
      meaning: "The extension runs without it: no saved rules, no proposals, alert mode, and"
        + " agent access off. It refuses every"
        + " change, approving and turning agent access on included, until it starts with a"
        + " policy it can read. This development build does not decide connections from the"
        + " policy yet, so what the filter lets through is unchanged.",
      remedy: remedy)
  }
}
