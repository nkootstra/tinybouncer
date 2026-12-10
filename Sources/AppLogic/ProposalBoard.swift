import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

/// The proposals as the Proposals tab lists them: those waiting for a person, newest first, and
/// below them the latest resolved ones.
public struct ProposalBoard: Hashable, Sendable {
  /// The most resolved proposals listed.
  public static let resolvedLimit = 20

  public let pending: [ProposalCard]
  public let resolved: [ProposalCard]

  /// - Parameters:
  ///   - audit: Audit entries, to find the one that filed each proposal.
  ///   - rules: The rules now, to show what a removal or an update acts on.
  public init(proposals: [Proposal], audit: [AuditEntry], rules: [Rule]) {
    func card(_ proposal: Proposal) -> ProposalCard {
      let filing = audit.first {
        $0.proposalID == proposal.id && $0.result == .known(.proposed)
      }
      return ProposalCard(proposal, filing: filing, rules: rules)
    }
    let newestFirst = proposals.sorted { $0.createdAt > $1.createdAt }
    pending = newestFirst.filter { $0.status == .known(.pending) }.map(card)
    resolved = newestFirst.filter { $0.status != .known(.pending) }
      .prefix(Self.resolvedLimit).map(card)
  }
}

/// What came of a person's decision, in the app's words.
public struct DecisionOutcome: Hashable, Sendable {
  public let succeeded: Bool
  public let message: String
}

extension ControlSession {
  /// Reads what the Proposals tab shows, each a call of its own: the proposals, the rules, and,
  /// while one waits, the audit entries since the oldest waiting one, to show who filed it.
  public func proposalBoard() async -> Result<ProposalBoard, ControlError> {
    await call { client in
      let proposals = try await client.proposals()
      let rules = try await client.rules()
      let oldest = proposals.filter { $0.status == .known(.pending) }.map(\.createdAt).min()
      let audit =
        if let oldest {
          try await client.audit(
            query: AuditQuery(since: oldest, limit: AuditQuery.maximumLimit)
          ).entries
        } else {
          [AuditEntry]()
        }
      return ProposalBoard(proposals: proposals, audit: audit, rules: rules)
    }
  }

  /// Rejects the proposal `id`: one call, `rejectProposal`. A person's decision, so it needs no
  /// more proof than clicking: rejecting can only leave the policy as it is.
  public func reject(proposal id: UUID) async -> DecisionOutcome {
    switch await call({ client in try await client.rejectProposal(id: id) }) {
    case .success:
      DecisionOutcome(succeeded: true, message: "Rejected. Nothing was changed.")
    case .failure(let error):
      DecisionOutcome(
        succeeded: false, message: "Not rejected. " + ControlErrorText.sentence(error))
    }
  }
}

/// A Control API error in the app's words, with any text from the service escaped.
public enum ControlErrorText {
  public static func sentence(_ error: ControlError) -> String {
    switch error {
    case .notPermitted:
      "The extension does not let this app do that."
    case .notFound:
      "The extension no longer has it."
    case .alreadyExists:
      "A rule like that exists already."
    case .revisionConflict:
      "A rule it acts on changed since, so nothing was changed."
    case .tooManyProposals:
      "Too many proposals are waiting."
    case .notPending(let status):
      "It is \(ProposalWords.status(status)) already."
    case .invalidRequest(let reason):
      "The extension refused the request: \(shown(reason, limit: 200))"
    case .unavailable:
      "The extension did not answer."
    case .storeUnavailable:
      "The extension refuses every change while it cannot read its saved policy."
    case .rateLimited(let retryAt, _):
      "Too many changes in a while; try again after \(retryAt.formatted(date: .omitted, time: .standard))."
    case .agentAccessOff:
      "Agent access is off."
    case .unsupportedVersion, .unsupportedCall, .unrecognized, .undecodableAnswer:
      "The extension is from another release, and this app cannot read its answer."
    }
  }
}
