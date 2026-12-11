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
  /// Let AI agents use the Control API again.
  case turnAgentAccessOn
  /// Shut every AI agent out at once.
  case turnAgentAccessOff
  /// Let an AI agent make a narrow allow rule without asking.
  case turnNarrowAllowOn
  /// Make every allow an agent asks for wait for a person again.
  case turnNarrowAllowOff

  /// Whether the app asks the system to confirm the owner is present before sending it: only for
  /// what can widen access. Rejecting and turning agent access off can only take power away.
  public var requiresPresence: Bool {
    switch self {
    case .approve, .turnAgentAccessOn, .turnNarrowAllowOn: true
    case .reject, .turnAgentAccessOff, .turnNarrowAllowOff: false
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

  /// What turning agent access on does.
  public static let agentAccessOn =
    "turn agent access on, so AI agents may use Tiny Bouncer through its MCP server again"
}

extension PresenceReason {
  /// What turning on narrow allows by agents does.
  public static let narrowAllowOn =
    "let AI agents allow one program to reach one host for up to an hour without asking you"
}

/// Narrow allows by agents as the switch shows it, from what the service reported: on only when
/// the service says on; an older service that does not report it, or a value this app does not
/// know, is never shown as on, and the switch is not offered for it.
public struct NarrowAllowState: Hashable, Sendable {
  public let isOn: Bool
  /// Whether the switch may be used: the service reported on or off and accepts changes.
  public let canSwitch: Bool
  /// What it means now, in the app's words.
  public let sentence: String

  public init(_ status: FirewallStatus) {
    let degraded = status.storeIssue != nil
    switch status.agentNarrowAllow {
    case .known(.on):
      isOn = true
      canSwitch = !degraded
      sentence =
        "On: an agent may allow one program to one host and port for up to an hour without"
        + " asking you. You are told and can undo it."
    case .known(.off):
      isOn = false
      canSwitch = !degraded
      sentence =
        degraded
        ? "Off, because the extension could not read its saved policy."
        : "Off: every allow an agent asks for waits for you."
    case .unknown:
      isOn = false
      canSwitch = false
      sentence = "The extension reported a state this app does not know."
    case nil:
      isOn = false
      canSwitch = false
      sentence = "The extension does not report it; it is from an older release."
    }
  }
}

/// Agent access as the switch shows it, from what the service reported: on only when the service
/// says on; an older service that does not report it, or a value this app does not know, is never
/// shown as on, and the switch is not offered for it.
public struct AgentAccessState: Hashable, Sendable {
  public let isOn: Bool
  /// Whether the switch may be used: the service reported on or off and accepts changes.
  public let canSwitch: Bool
  /// What it means now, in the app's words.
  public let sentence: String

  public init(_ status: FirewallStatus) {
    let degraded = status.storeIssue != nil
    switch status.agentAccess {
    case .known(.on):
      isOn = true
      canSwitch = !degraded
      sentence = "On: AI agents may use Tiny Bouncer through its MCP server."
    case .known(.off):
      isOn = false
      canSwitch = !degraded
      sentence =
        degraded
        ? "Off, because the extension could not read its saved policy. It cannot be turned on"
          + " until it can."
        : "Off: Tiny Bouncer answers no call from its MCP server, reads included."
    case .unknown:
      isOn = false
      canSwitch = false
      sentence = "The extension reported a state this app does not know."
    case nil:
      isOn = false
      canSwitch = false
      sentence = "The extension does not report it; it is from an older release."
    }
  }
}

extension ControlSession {
  /// Turns agent access on or off: one call, `setAgentAccess`. Turning it on lets agents back in,
  /// so it is sent only once `confirm` returns true for `PresenceReason.agentAccessOn`; turning it
  /// off is sent at once, without asking.
  public func setAgentAccess(
    _ access: AgentAccess, confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> DecisionOutcome {
    let action: PersonAction = access == .on ? .turnAgentAccessOn : .turnAgentAccessOff
    if action.requiresPresence, await !confirm(PresenceReason.agentAccessOn) {
      return DecisionOutcome(
        succeeded: false,
        message: "Agent access stays off: the system did not confirm it is you, so nothing was"
          + " sent.")
    }
    switch await call({ client in try await client.setAgentAccess(access) }) {
    case .success(let outcome):
      return switch (outcome.status, outcome.agentAccess) {
      case (.known(.applied), .known(.on)?):
        DecisionOutcome(succeeded: true, message: "Agent access is on.")
      case (.known(.applied), .known(.off)?):
        DecisionOutcome(succeeded: true, message: "Agent access is off.")
      case (.known(.proposed), _):
        DecisionOutcome(
          succeeded: false, message: "The extension filed it as a proposal for a person instead.")
      default:
        DecisionOutcome(
          succeeded: false,
          message: "The extension answered in a way this app does not know; the status shows"
            + " where agent access stands.")
      }
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Agent access not changed. " + ControlErrorText.sentence(error))
    }
  }
}

extension ControlSession {
  /// Turns narrow allows by agents on or off: one call, `setAgentNarrowAllow`. Turning it on gives
  /// agents power, so it is sent only once `confirm` returns true for
  /// `PresenceReason.narrowAllowOn`; turning it off is sent at once, without asking.
  public func setNarrowAllow(
    _ setting: AgentNarrowAllow, confirm: @Sendable (_ reason: String) async -> Bool
  ) async -> DecisionOutcome {
    let action: PersonAction = setting == .on ? .turnNarrowAllowOn : .turnNarrowAllowOff
    if action.requiresPresence, await !confirm(PresenceReason.narrowAllowOn) {
      return DecisionOutcome(
        succeeded: false,
        message: "Narrow allows by agents stay off: the system did not confirm it is you, so"
          + " nothing was sent.")
    }
    switch await call({ client in try await client.setAgentNarrowAllow(setting) }) {
    case .success(let outcome):
      return switch (outcome.status, outcome.agentNarrowAllow) {
      case (.known(.applied), .known(.on)?):
        DecisionOutcome(succeeded: true, message: "Agents may now allow narrowly on their own.")
      case (.known(.applied), .known(.off)?):
        DecisionOutcome(succeeded: true, message: "Every allow an agent asks for waits for you.")
      case (.known(.proposed), _):
        DecisionOutcome(
          succeeded: false, message: "The extension filed it as a proposal for a person instead.")
      default:
        DecisionOutcome(
          succeeded: false,
          message: "The extension answered in a way this app does not know; the status shows"
            + " where it stands.")
      }
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false,
        message: "Narrow allows not changed. " + ControlErrorText.sentence(error))
    }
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
