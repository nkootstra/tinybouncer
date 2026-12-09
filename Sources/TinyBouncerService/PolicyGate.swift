import ControlAPI
import TinyBouncerCore

// The write gate: the one way a change reaches the rules. A change is classified by `effect`,
// `authorize` decides from that and the caller's role whether it is made, filed as a proposal or
// refused, and only an `AuthorizedChange`, which only `authorize` can make, is applied by
// `PolicyState.apply`.

/// Whether `change` can only take traffic away from what `state` allows.
///
/// Widening unless shown otherwise: a change is tightening only when no connection, under any
/// rules, mode, filter state or time, can get a verdict further up deny < ask < allow because of
/// it. Every change not listed here, a new kind included, is widening until someone shows it
/// tightens here, and `GateOracleTests` checks the claim against the snapshot's verdicts.
package func effect(of change: PolicyChange, on state: PolicyState) -> ChangeEffect {
  switch change {
  case .addRule(let rule):
    // A deny rule either wins a connection, whose verdict becomes deny, or changes nothing. An
    // allow rule can lift a deny; an ask rule can lift a deny to ask, or to allow in silentAllow.
    return rule.definition.action == .deny ? .tightening : .widening
  case .removeRule(let id, let ifRevision):
    // An allow rule either wins a connection, whose verdict is allow, the most open there is, or
    // decides nothing; without it the next rule or the mode decides, which can be no more open.
    // A deny or ask rule may be what holds a connection back. A rule the caller has not seen as it
    // is now is not classified.
    guard let rule = state.rule(id: id), rule.revision == ifRevision else { return .widening }
    return rule.definition.action == .allow ? .tightening : .widening
  }
}

/// What the gate decided for a change.
package enum Authorization: Sendable {
  /// The change may be made now.
  case apply(AuthorizedChange)
  /// The change must wait for a person: the caller may file proposals but not make it.
  case propose
  /// The caller may neither make the change nor propose it; `requiredRole` could.
  case refuse(requiredRole: CallerRole)
}

/// A change the gate allowed, with the provenance the rules it makes will carry.
///
/// Its initializer is `fileprivate`: nothing outside this file can make one, so every change that
/// reaches `PolicyState.apply` went through `authorize`.
package struct AuthorizedChange: Sendable {
  package let change: PolicyChange
  /// The `origin` of every rule the change makes.
  package let origin: RuleOrigin
  /// The `createdBy` of every rule the change makes.
  package let createdBy: String

  fileprivate init(change: PolicyChange, origin: RuleOrigin, createdBy: String) {
    self.change = change
    self.origin = origin
    self.createdBy = createdBy
  }
}

/// Decides whether `change`, asked for by `requester`, is made on the authority of `authority`.
///
/// A caller asking for itself passes its own role as `authority`; a person approving a proposal
/// passes theirs, while the rules keep the provenance of the caller that asked. `agent` and
/// `operator` make tightening changes and propose widening ones; `editor` and `admin` make every
/// change; `reader` is refused.
package func authorize(
  _ change: PolicyChange, authority: CallerRole, requester: Caller, on state: PolicyState
) -> Authorization {
  let needed: CallerRole =
    switch effect(of: change, on: state) {
    case .tightening: .agent
    case .widening: .editor
    }
  guard authority >= needed else {
    return authority >= .agent ? .propose : .refuse(requiredRole: .agent)
  }
  return .apply(
    AuthorizedChange(
      change: change, origin: requester.role >= .editor ? .user : .agent,
      createdBy: requester.name))
}
