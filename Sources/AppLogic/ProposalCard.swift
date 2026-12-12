import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

/// One change of a proposal as the app shows it: a heading in the app's own words, and the
/// labelled values it acts on, escaped.
public struct ChangeCard: Hashable, Sendable {
  public let title: String
  public let fields: [DetailField]
  /// Something the person should know before deciding, in the app's words, such as that the rule
  /// a removal names has changed since; nil when there is nothing.
  public let note: String?
}

/// A proposal as the Proposals tab shows it, everything a person needs to decide, with every
/// string a caller could have chosen escaped and capped, and each kept apart from the app's own
/// wording: who asked, as the extension verified it and as the caller merely claimed; when; each
/// change in plain words; its effect; and until when it waits.
public struct ProposalCard: Identifiable, Hashable, Sendable {
  /// The most Unicode scalars of the reason the app shows.
  public static let reasonLimit = Proposal.maximumRationaleLength

  public let id: UUID
  /// The changes in a few of the app's words, such as "2 changes: add a rule, turn agent access
  /// on".
  public let summary: String
  public let status: String
  public let isPending: Bool
  /// Who asked, as the extension verified it: the name it records, and where the audit log has
  /// the entry that filed it, the kind, role, user and signature.
  public let verified: [DetailField]
  /// What the caller said about itself, which nothing checked; empty when it claimed nothing.
  public let claimed: [DetailField]
  /// Why `verified` holds only the name, in the app's words; nil when the audit entry was found.
  public let auditNote: String?
  public let createdAt: Date
  /// When it was settled; nil while it waits or when not recorded.
  public let resolvedAt: Date?
  public let expiresAt: Date
  /// Who resolved it and when, for one that is no longer pending.
  public let resolved: [DetailField]
  public let changes: [ChangeCard]
  /// How the proposal would change traffic, in the app's words.
  public let effect: String
  /// The reason the requester gave, in its own words, escaped; nil when it gave none.
  public let reason: String?
  /// Why it cannot be approved, in the app's words; nil when it can.
  public let approvalBlocked: String?
  /// How long what it allows lasts, when it ends by itself.
  public let timeLimit: TimeLimit?
  /// What the sheet before Touch ID states about approving it.
  public let approval: ApprovalChecks

  /// - Parameters:
  ///   - filing: The audit entry that filed the proposal, nil when it was not found.
  ///   - rules: The rules now, to show what a removal or an update acts on.
  public init(_ proposal: Proposal, filing: AuditEntry?, rules: [Rule]) {
    id = proposal.id
    summary = ProposalWords.summary(proposal.changes)
    status = ProposalWords.status(proposal.status)
    isPending = proposal.status == .known(.pending)
    createdAt = proposal.createdAt
    resolvedAt = proposal.resolvedAt
    expiresAt = proposal.expiresAt
    changes = proposal.changes.map { ProposalWords.card($0, rules: rules) }
    timeLimit = TimeLimit(proposal.changes)
    approval = ApprovalChecks(proposal, filing: filing)
    effect =
      "Widens access. The extension files a change as a proposal only when, taken together, it"
      + " may let more traffic through or give agents more power."
    reason = proposal.rationale.isEmpty ? nil : shown(proposal.rationale, limit: Self.reasonLimit)

    // Names and claims hold at most `ClaimedClient.maximumLength` scalars where the service checks
    // them; the cap leaves room for their escapes, so none is cut short.
    let nameLimit = ClaimedClient.maximumLength * 2
    var verified = [DetailField("Name", proposal.requestedBy, limit: nameLimit)]
    var claimed: [DetailField] = []
    if let filing {
      let actor = filing.actor
      verified.append(DetailField("Kind", ProposalWords.kind(actor.identity.kind)))
      if let role = actor.role { verified.append(DetailField("Role", role.shown(\.rawValue))) }
      if let user = actor.identity.user {
        verified.append(DetailField("User", "\(user.id), \(user.name)", limit: nameLimit))
      }
      if let codeID = actor.identity.code?.codeID {
        verified.append(
          DetailField("Signed as", codeID, limit: RuleWords.identifyingLimit))
      }
      if let claim = actor.claimedClient {
        claimed = [
          DetailField("Name", claim.name, limit: nameLimit),
          DetailField("Version", claim.version, limit: nameLimit),
        ]
      }
      auditNote = nil
    } else {
      auditNote =
        "The audit log entry that filed this proposal was not found, so only the name the"
        + " extension recorded is shown, and nothing the requester claimed."
    }
    self.verified = verified
    self.claimed = claimed

    var resolved: [DetailField] = []
    if let by = proposal.resolvedBy { resolved.append(DetailField("By", by)) }
    if let at = proposal.resolvedAt { resolved.append(DetailField("At", at.formatted(.iso8601))) }
    self.resolved = resolved

    approvalBlocked =
      if !isPending {
        "It is \(status) and can no longer be approved."
      } else if proposal.changes.contains(where: { if case .unknown = $0 { true } else { false } })
      {
        "It holds a change this version of the app cannot read, so the app cannot show everything"
          + " approving would change. Reject it, or read it with a matching release."
      } else {
        nil
      }
  }
}

/// How the app words a proposal's changes, in its own words only: never text a caller chose,
/// which goes into `DetailField` values.
public enum ProposalWords {
  /// A few words for one change, such as "add a rule".
  public static func kind(of change: Open<PolicyChange>) -> String {
    switch change {
    case .known(.addRule): "add a rule"
    case .known(.removeRule): "remove a rule"
    case .known(.updateRule): "change a rule"
    case .known(.setMode): "change the mode"
    case .known(.pauseFilter): "pause the filter"
    case .known(.resumeFilter): "resume the filter"
    case .known(.setAgentAccess(.on)): "turn agent access on"
    case .known(.setAgentAccess(.off)): "turn agent access off"
    case .known(.setAgentNarrowAllow(.on)): "let agents allow narrowly"
    case .known(.setAgentNarrowAllow(.off)): "stop agents allowing on their own"
    case .unknown: "make a change this app cannot read"
    }
  }

  /// The number of changes and what they are, such as "2 changes: add a rule, turn agent access
  /// on". A change this version cannot read comes first, so it is never cut from sight.
  public static func summary(_ changes: [Open<PolicyChange>]) -> String {
    let unknown = changes.filter { if case .unknown = $0 { true } else { false } }
    let known = changes.filter { if case .known = $0 { true } else { false } }
    let kinds = (unknown + known).map(kind(of:))
    let count = changes.count == 1 ? "1 change" : "\(changes.count) changes"
    return kinds.isEmpty ? "No changes" : "\(count): " + kinds.joined(separator: ", ")
  }

  static func status(_ status: Open<ProposalStatus>) -> String {
    switch status {
    case .known(.pending): "waiting"
    case .known(.approved): "approved"
    case .known(.rejected): "rejected"
    case .known(.expired): "expired"
    case .unknown: "in a state this app does not know"
    }
  }

  static func kind(_ kind: Open<CallerIdentity.Kind>) -> String {
    switch kind {
    case .known(.mcp): "MCP server (an AI agent)"
    case .known(.cli): "the tinybouncer command"
    case .known(.app): "the Tiny Bouncer app"
    case .known(.service): "the extension itself"
    case .unknown: "a kind this app does not know"
    }
  }

  /// What the mode is meant to do, in the app's words. Not what this build does: see `modeNote`.
  public static func mode(_ mode: OperationMode) -> String {
    switch mode {
    case .alertOnRisk:
      "Quiet (recommended): apps you can trust connect without asking; Tiny Bouncer asks only "
        + "about unsigned or untrusted code. Everything is listed in Activity"
    case .alert: "Alert: asks you about a connection no rule covers, or an ask rule covers"
    case .silentAllow: "Allow unknown: allows a connection no rule covers, or an ask rule covers"
    case .silentDeny: "Deny unknown: denies a connection no rule covers, or an ask rule covers"
    }
  }

  /// What this build does whatever the mode is: it asks nobody and drops only by a deny rule.
  public static let modeNote =
    "This build does not enforce modes yet: it allows and logs such connections."

  static func card(_ change: Open<PolicyChange>, rules: [Rule]) -> ChangeCard {
    switch change {
    case .known(.addRule(let rule)):
      return ChangeCard(title: "Add a rule", fields: RuleWords.fields(rule), note: nil)
    case .known(.removeRule(let id, let ifRevision)):
      let (fields, note) = existing(id, ifRevision, rules)
      return ChangeCard(title: "Remove a rule", fields: fields, note: note)
    case .known(.updateRule(let id, let ifRevision, let set)):
      let (current, note) = existing(id, ifRevision, rules)
      var fields = current
      if let definition = set.definition {
        fields += RuleWords.fields(definition).map {
          DetailField("New \($0.label.lowercased())", sameValueAs: $0)
        }
      }
      if let lifetime = set.lifetime {
        fields.append(DetailField("New lasts", RuleWords.lifetime(lifetime)))
      }
      if let enabled = set.enabled {
        fields.append(DetailField("New state", enabled ? "on" : "off"))
      }
      if let notes = set.notes {
        fields.append(DetailField("New notes", notes, limit: RuleWords.notesLimit))
      }
      return ChangeCard(title: "Change a rule", fields: fields, note: note)
    case .known(.setMode(let mode)):
      return ChangeCard(
        title: "Change the mode", fields: [], note: Self.mode(mode) + ". " + Self.modeNote)
    case .known(.pauseFilter(let minutes)):
      return ChangeCard(
        title: "Pause the filter for \(minutes) minutes", fields: [],
        note: "From the moment it is approved, every connection is allowed until the pause ends.")
    case .known(.resumeFilter):
      return ChangeCard(
        title: "Resume the filter", fields: [], note: "The rules and the mode decide again.")
    case .known(.setAgentAccess(.on)):
      return ChangeCard(
        title: "Turn agent access on", fields: [],
        note: "AI agents may use Tiny Bouncer through its MCP server again.")
    case .known(.setAgentAccess(.off)):
      return ChangeCard(
        title: "Turn agent access off", fields: [],
        note: "Tiny Bouncer answers no call from its MCP server.")
    case .known(.setAgentNarrowAllow(.on)):
      return ChangeCard(
        title: "Let agents allow narrowly", fields: [],
        note: "An agent may then allow one program to reach one host on one port for up to an "
          + "hour without asking you first. Anything wider still waits for you.")
    case .known(.setAgentNarrowAllow(.off)):
      return ChangeCard(
        title: "Stop agents allowing on their own", fields: [],
        note: "Every allow an agent asks for waits for you.")
    case .unknown(let value):
      return ChangeCard(
        title: "A change this app cannot read",
        fields: [DetailField("As sent", "\(value)", limit: 300)],
        note: "Approving is refused while a proposal holds one.")
    }
  }

  /// The rule `id` as it is now, or what the person should know when it is not as the proposal
  /// saw it; the service refuses the change then, so the app only says so.
  private static func existing(_ id: UUID, _ ifRevision: Int, _ rules: [Rule])
    -> ([DetailField], String?)
  {
    guard let rule = rules.first(where: { $0.id == id }) else {
      return (
        [DetailField("Rule", id.uuidString)],
        "That rule is no longer there, so approving would fail and change nothing."
      )
    }
    let note =
      rule.revision == ifRevision
      ? nil
      : "That rule changed after the proposal was filed, so approving would fail and change"
        + " nothing."
    return (RuleWords.fields(rule), note)
  }
}
