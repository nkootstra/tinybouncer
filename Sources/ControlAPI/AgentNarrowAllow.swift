/// Whether an agent may allow narrowly on its own: the switch a person turns on so that an agent
/// need not wait for approval to let one program reach one host on one port for a short while.
///
/// Off by default. While it is `on`, an `addRule` or `updateRule` from a caller below `editor`
/// that would widen access is made at once instead of filed as a proposal, but only when the rule
/// is a narrow allow (`RuleDefinition.isNarrowAllow`): one program by code ID, one exact host or
/// address, one port, one protocol, outgoing, at most an hour from the request, normal priority.
/// Everything else an agent asks for waits for a person as before, and the audit log records each
/// narrow allow with the reason `narrowAgentAllow`. The rest of the rules for agent access, the
/// write limit included, are unchanged. It changes no verdict itself.
///
/// It goes through the write gate like every setting: turning it off takes power from agents and
/// is made at once for any caller who may write; turning it on gives it, which only a person may
/// do, as a proposal would. A service that cannot read its saved policy runs with it off.
///
/// On the wire: `"on"` or `"off"`. A newer service may add values; a client keeps one it does not
/// know as unknown.
public enum AgentNarrowAllow: String, Hashable, Sendable, Codable, CaseIterable {
  case on
  case off
}

extension AgentNarrowAllow: ExtensibleValue {}
