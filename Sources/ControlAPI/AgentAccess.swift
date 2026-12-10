/// Whether AI agents may use the Control API: the switch a person turns off to shut every agent
/// out at once.
///
/// While it is `off`, the service answers every call from a caller the host identified as the MCP
/// server, reads included, with `agentAccessOff`; other callers are unaffected. It changes no
/// verdict: the filter decides connections from the rules, the mode and the filter state alone.
/// It still goes through the write gate, because it decides who may change those. Turning it off
/// can only take an agent's power away and is made at once, even for an agent; turning it on gives
/// that power back and needs a person, as a proposal would. A service that cannot read its saved
/// policy runs with it off.
///
/// On the wire: `"on"` or `"off"`. A newer service may add values; a client keeps one it does not
/// know as unknown.
public enum AgentAccess: String, Hashable, Sendable, Codable, CaseIterable {
  case on
  case off
}

extension AgentAccess: ExtensibleValue {}
