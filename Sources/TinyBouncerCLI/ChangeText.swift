import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

/// How the write commands report what the service did with a change, and the exit code for it.
enum ChangeText {
  enum Kind {
    case add, update, remove
  }

  /// Prints `outcome` as the Control API's answer in JSON, or for a person, and returns its exit
  /// code: success for a change made or a dry run, `ExitStatus.proposed` for a change filed as a
  /// proposal, and failure for an outcome this version does not know, which may or may not have
  /// changed something.
  static func show(_ outcome: ChangeOutcome, of kind: Kind, output: Output) throws(ControlError)
    -> Int32
  {
    let response = ControlResponse.change(outcome)
    switch outcome.status {
    case .known(.applied):
      guard let rule = outcome.rule else { throw .undecodableAnswer }
      try output.show(response, text: applied(rule, of: kind, auditID: outcome.auditID))
      return ExitStatus.success
    case .known(.proposed):
      guard let proposal = outcome.proposal else { throw .undecodableAnswer }
      try output.show(response, text: proposed(proposal, auditID: outcome.auditID))
      return ExitStatus.proposed
    case .known(.wouldApply):
      try output.show(
        response,
        text: "Would apply (\(effect(outcome.effect))). Dry run: nothing was changed.\n")
      return ExitStatus.success
    case .known(.wouldPropose):
      try output.show(
        response,
        text: """
          Would propose (\(effect(outcome.effect))): a person would have to approve it. Dry run: \
          nothing was changed.

          """)
      return ExitStatus.success
    case .unknown:
      try output.showFailing(
        response,
        text: """
          The Tiny Bouncer extension answered with an outcome this tool does not know \
          (\(TerminalText.sanitized(outcome.status.shown(\.rawValue)))), so whether anything \
          changed is unclear: check with `tinybouncer rules list`, and install matching releases.

          """)
      return ExitStatus.failure
    }
  }

  private static func applied(_ rule: Rule, of kind: Kind, auditID: UUID?) -> String {
    let done =
      switch kind {
      case .add: "Added rule \(rule.id.uuidString) at revision \(rule.revision)."
      case .update: "Updated rule \(rule.id.uuidString), now at revision \(rule.revision)."
      case .remove: "Removed rule \(rule.id.uuidString)."
      }
    return RuleText.table([rule]) + "\n" + done + "\n" + audit(auditID)
  }

  private static func proposed(_ proposal: Proposal, auditID: UUID?) -> String {
    """
    Proposed: a person must approve this change before it takes effect; nothing changed yet.
    Proposal \(proposal.id.uuidString) waits until \(proposal.expiresAt.iso8601Text).

    """ + audit(auditID)
  }

  private static func audit(_ id: UUID?) -> String {
    id.map { "Audit entry \($0.uuidString).\n" } ?? ""
  }

  /// `tightening` or `widening`, or an effect this version does not know, escaped.
  private static func effect(_ effect: Open<ChangeEffect>?) -> String {
    guard let effect else { return "effect not given" }
    return TerminalText.sanitized(effect.shown(\.rawValue))
  }
}
