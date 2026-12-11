import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

/// How the write commands report what the service did with a change, and the exit code for it.
enum ChangeText {
  enum Kind {
    case add, update, remove, setMode, pauseFilter, resumeFilter, setAgentAccess
    case setAgentNarrowAllow

    /// The command that shows what the change acts on.
    fileprivate var check: String {
      switch self {
      case .add, .update, .remove: "tinybouncer rules list"
      case .setMode, .pauseFilter, .resumeFilter, .setAgentAccess, .setAgentNarrowAllow:
        "tinybouncer status"
      }
    }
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
      let text = try applied(outcome, of: kind)
      try output.show(response, text: text)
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
          changed is unclear: check with `\(kind.check)`, and install matching releases.

          """)
      return ExitStatus.failure
    }
  }

  /// Prints the outcome of an import as `show` prints a change's, with the same exit codes, and
  /// how many rules it added and skipped.
  static func show(_ outcome: ImportOutcome, output: Output) throws(ControlError) -> Int32 {
    let response = ControlResponse.imported(outcome)
    let rules = RulesFileText.rules(outcome.added)
    let skipped =
      outcome.skipped == 0
      ? "" : "Skipped \(RulesFileText.rules(outcome.skipped)) there already.\n"
    switch outcome.status {
    case .known(.applied):
      guard let made = outcome.rules else { throw .undecodableAnswer }
      try output.show(
        response,
        text: RuleText.table(made) + "\nImported \(rules).\n" + skipped + audit(outcome.auditID))
      return ExitStatus.success
    case .known(.proposed):
      guard let proposal = outcome.proposal else { throw .undecodableAnswer }
      try output.show(
        response,
        text: """
          Proposed: a person must approve this import before any of its \(rules) takes effect; \
          nothing changed yet.
          Proposal \(proposal.id.uuidString) waits until \(proposal.expiresAt.iso8601Text).

          """ + skipped + audit(outcome.auditID))
      return ExitStatus.proposed
    case .known(.wouldApply):
      try output.show(
        response,
        text: "Would import \(rules) (\(effect(outcome.effect))). " + skipped
          + "Dry run: nothing was changed.\n")
      return ExitStatus.success
    case .known(.wouldPropose):
      try output.show(
        response,
        text: "Would propose importing \(rules) (\(effect(outcome.effect))): a person would "
          + "have to approve them. " + skipped + "Dry run: nothing was changed.\n")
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

  /// What an applied change did: the rule it acted on, or the mode or filter state it left. The
  /// field the change acts on must be there.
  private static func applied(_ outcome: ChangeOutcome, of kind: Kind) throws(ControlError)
    -> String
  {
    let auditID = outcome.auditID
    switch kind {
    case .add, .update, .remove:
      guard let rule = outcome.rule else { throw .undecodableAnswer }
      let done =
        switch kind {
        case .add: "Added rule \(rule.id.uuidString) at revision \(rule.revision)."
        case .update: "Updated rule \(rule.id.uuidString), now at revision \(rule.revision)."
        default: "Removed rule \(rule.id.uuidString)."
        }
      return RuleText.table([rule]) + "\n" + done + "\n" + audit(auditID)
    case .setMode:
      guard let mode = outcome.mode else { throw .undecodableAnswer }
      let done =
        switch mode {
        case .known(let mode): "The mode is \(mode.rawValue) now: \(ModeText.meaning(of: mode))."
        case .unknown:
          "The mode is \(TerminalText.sanitized(mode.shown(\.rawValue))) now."
        }
      return done + "\n" + audit(auditID)
    case .pauseFilter, .resumeFilter:
      guard let filter = outcome.filter else { throw .undecodableAnswer }
      let done =
        switch filter {
        case .known(.running): "The filter is running."
        case .known(.paused(let until)):
          "The filter is paused until \(until.iso8601Text): every connection is allowed until then."
        case .known(.off): "The filter is off."
        case .unknown(let value):
          "The filter is \(TerminalText.sanitized("unknown: \(value)", limit: 300)) now."
        }
      return done + "\n" + audit(auditID)
    case .setAgentAccess:
      guard let access = outcome.agentAccess else { throw .undecodableAnswer }
      let done =
        switch access {
        case .known(.on):
          "Agent access is on: AI agents may use Tiny Bouncer through its MCP server."
        case .known(.off): "Agent access is off: Tiny Bouncer answers no call from its MCP server."
        case .unknown:
          "Agent access is \(TerminalText.sanitized(access.shown(\.rawValue))) now."
        }
      return done + "\n" + audit(auditID)
    case .setAgentNarrowAllow:
      guard let setting = outcome.agentNarrowAllow else { throw .undecodableAnswer }
      let done =
        switch setting {
        case .known(.on):
          "Narrow allows by agents are on: an agent may allow one program to one host and port "
            + "for up to an hour without asking you."
        case .known(.off):
          "Narrow allows by agents are off: every allow an agent asks for waits for a person."
        case .unknown:
          "Narrow allows by agents are \(TerminalText.sanitized(setting.shown(\.rawValue))) now."
        }
      return done + "\n" + audit(auditID)
    }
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
