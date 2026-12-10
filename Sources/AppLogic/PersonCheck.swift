import ControlAPI
import Foundation
import TinyBouncerClient

/// What a person does in the app that changes the policy, and which of those the app sends only
/// after the system confirmed that the Mac's owner is at it (Touch ID or the account password).
///
/// What that proves, and what it does not: it gates the app's own buttons, so a click the person
/// did not make, such as one synthesized by another program through accessibility, does not
/// approve or widen anything without the owner's finger or password. It proves nothing to the
/// extension: the service still trusts every `admin` connection, and only code signed as the app by
/// the same team gets one (`ControlGrant`). Another program that could make the app send a call,
/// or a build of the app signed by the same team without this check, is not stopped by it.
public enum PersonAction: Hashable, Sendable, CaseIterable {
  /// Make every change of a proposal: it widens access, which is why it was a proposal.
  case approve
  /// Close a proposal without changing anything.
  case reject

  /// Whether the app asks the system to confirm the owner is present before sending it: only for
  /// what can widen access. Rejecting can only leave the policy as it was.
  public var requiresPresence: Bool {
    switch self {
    case .approve: true
    case .reject: false
    }
  }
}

/// The reasons the system shows when it asks the owner to confirm, in the app's own words only:
/// never text a caller chose, which a requester could word to mislead. macOS shows each as the end
/// of "“Tiny Bouncer” is trying to …".
public enum PresenceReason {
  /// What approving `proposal` would do: how many changes, and of which kinds.
  public static func approving(_ proposal: Proposal) -> String {
    let kinds = proposal.changes.map(ProposalWords.kind(of:))
    let list =
      switch kinds.count {
      case 0: "no changes"
      case 1: kinds[0]
      default: kinds.dropLast().joined(separator: ", ") + " and " + kinds[kinds.count - 1]
      }
    let count = proposal.changes.count == 1 ? "1 change" : "\(proposal.changes.count) changes"
    return "approve a proposal with \(count): \(list)"
  }
}

extension ControlSession {
  /// Approves the proposal `id` once a person confirms it: reads it first (`getProposal`), as the
  /// CLI does, refuses one that is not waiting or holds a change this app cannot read, asks
  /// `confirm` with the reason for what that read holds, and only when it returns true sends
  /// `approveProposal`. When it returns false nothing more is sent. A proposal's changes are fixed
  /// when it is filed, so the ones the reason names are the ones approved.
  ///
  /// - Parameter confirm: Asks the system to confirm the Mac's owner is present, showing the
  ///   reason; true only when the owner confirmed. It must fail closed.
  public func approve(
    proposal id: UUID, confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> DecisionOutcome {
    let proposal: Proposal
    switch await call({ client in try await client.proposal(id: id) }) {
    case .success(let read): proposal = read
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not approved. " + ControlErrorText.sentence(error))
    }
    guard proposal.status == .known(.pending) else {
      return DecisionOutcome(
        succeeded: false,
        message: "Not approved. It is \(ProposalWords.status(proposal.status)) already.")
    }
    guard proposal.changes.allSatisfy({ if case .known = $0 { true } else { false } }) else {
      return DecisionOutcome(
        succeeded: false,
        message: "Not approved. It holds a change this app cannot read, so it cannot show"
          + " everything approving would change.")
    }
    guard await confirm(PresenceReason.approving(proposal)) else {
      return DecisionOutcome(
        succeeded: false,
        message: "Not approved: the system did not confirm it is you, so nothing was sent.")
    }
    switch await call({ client in try await client.approveProposal(id: id) }) {
    case .success:
      return DecisionOutcome(succeeded: true, message: "Approved. Its changes are made.")
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not approved. " + ControlErrorText.sentence(error))
    }
  }
}
