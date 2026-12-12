import ControlAPI
import Foundation
import TinyBouncerCore

// The write gate: the one way a change reaches the policy. A change is classified by `effect`,
// `authorize` decides from that and the caller's role whether it is made, filed as a proposal or
// refused, and only an `AuthorizedChange`, which only `authorize` can make, is applied by
// `PolicyState.apply`. One exception to "widening waits for a person" exists, below: a narrow allow
// from an agent, when a person has turned that on.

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
  case .updateRule(let id, let ifRevision, let set):
    guard let rule = state.rule(id: id), rule.revision == ifRevision else { return .widening }
    return updateTightens(from: rule, to: set.applied(to: rule)) ? .tightening : .widening
  case .setMode(let mode):
    // The mode decides every connection no rule covers, and every one an ask rule covers outside
    // alert: deny in silentDeny, ask in alert, ask for a risky program and allow for any other in
    // alertOnRisk, allow in silentAllow. A move toward silentDeny lowers those verdicts and
    // touches no other; any other move, the same mode included, is not shown to tighten.
    return mode.openness < state.mode.openness ? .tightening : .widening
  case .pauseFilter:
    // While paused, every connection is allowed. A new end for a pause that is on may come
    // sooner, but nothing here tells a person's pause from a caller's, so every pause waits.
    return .widening
  case .resumeFilter:
    // Ends a pause, under which every connection was allowed, the most open there is: from now
    // the rules and the mode decide, which can be no more open. A filter that is not paused is
    // not classified; the request path refuses resuming it.
    guard case .paused = state.filter else { return .widening }
    return .tightening
  case .setAgentAccess(let access):
    // Changes no verdict at all: the filter decides from the rules, the mode and the filter state,
    // none of which it touches. Gated all the same, because it decides who may change them.
    // Turning it off only takes the MCP server's calls away; turning it on, the same value
    // included, gives them back, which only a person may do.
    return access == .off ? .tightening : .widening
  case .setAgentNarrowAllow(let setting):
    // Changes no verdict by itself, but turning it on lets an agent make allow rules without a
    // person, which only a person may give; turning it off only takes that away.
    return setting == .off ? .tightening : .widening
  }
}

extension OperationMode {
  /// How much a connection the mode decides gets through: silentDeny < alert < alertOnRisk <
  /// silentAllow. alertOnRisk asks about some programs and allows the rest, so it lets more
  /// through than alert, which asks about every one, and less than silentAllow, which asks none.
  fileprivate var openness: Int {
    switch self {
    case .silentDeny: 0
    case .alert: 1
    case .alertOnRisk: 2
    case .silentAllow: 3
    }
  }
}

/// Whether an update from `before` to `after` is one of the few shown to tighten. It changes
/// exactly one thing, judged by the result and not by the keys sent, and that one thing is:
///
/// - disabling an allow rule, which is removing it as far as traffic goes;
/// - enabling a deny rule, which is adding it;
/// - turning an allow or ask rule into a deny rule with every other criterion the same. The rule
///   ranks at least as high as before on every step of precedence, so it still wins what it won,
///   now with deny, and where it now wins too, the verdict becomes deny.
///
/// Notes cannot change a verdict, but they are what a person reads to decide about a rule, so an
/// agent rewriting them waits for a person. A new lifetime can lengthen an allow rule or shorten a
/// deny rule, and `untilQuit` and `untilLogout` end outside any snapshot, so no lifetime change is
/// trusted. Everything else, an ask rule enabled or disabled included, is widening.
private func updateTightens(from before: Rule, to after: Rule) -> Bool {
  let changed = [
    before.definition != after.definition, before.lifetime != after.lifetime,
    before.enabled != after.enabled, before.notes != after.notes,
  ]
  guard changed.count(where: { $0 }) == 1 else { return false }
  if before.enabled != after.enabled {
    return before.definition.action == (after.enabled ? .deny : .allow)
  }
  if before.definition != after.definition {
    var denying = before.definition
    denying.action = .deny
    return before.definition.action != .deny && after.definition == denying
  }
  return false
}

/// Whether `changes`, made together in order, can only take traffic away from what `state`
/// allows.
///
/// Tightening when it holds one change that tightens, or only `addRule` changes that each do: whether
/// a rule tightens depends on its action alone, not on the state the changes before it leave, and
/// each new deny rule either wins a connection, whose verdict becomes deny, or changes nothing.
/// Anything else, such as two changes where the second is classified on a state the first has
/// changed, is widening until someone shows otherwise. An empty batch is widening too.
package func effect(of changes: [PolicyChange], on state: PolicyState) -> ChangeEffect {
  if changes.count == 1 { return effect(of: changes[0], on: state) }
  let tightens = changes.allSatisfy { change in
    guard case .addRule = change else { return false }
    return effect(of: change, on: state) == .tightening
  }
  return !changes.isEmpty && tightens ? .tightening : .widening
}

/// What the gate decided for a change, or for several made as one: `Granted` is what it may make.
package enum Authorization<Granted: Sendable>: Sendable {
  /// The change may be made now.
  case apply(Granted)
  /// The change must wait for a person: the caller may file proposals but not make it.
  case propose
  /// The caller may neither make the change nor propose it; `requiredRole` could.
  case refuse(requiredRole: CallerRole)
  /// Nobody may make the change: it removes or rewrites a built-in rule, which can only be
  /// switched on or off.
  case protectedRule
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
  /// Why the gate let it through when that was not the caller's role: set only on the narrow agent
  /// allow path, and recorded in the audit log.
  package let reason: AuditReason?

  fileprivate init(
    change: PolicyChange, origin: RuleOrigin, createdBy: String, reason: AuditReason? = nil
  ) {
    self.change = change
    self.origin = origin
    self.createdBy = createdBy
    self.reason = reason
  }
}

/// Decides whether `change`, asked for by `requester`, is made on the authority of `authority`.
///
/// A caller asking for itself passes its own role as `authority`; a person approving a proposal
/// passes theirs, while the rules keep the provenance of the caller that asked. `agent` and
/// `operator` make tightening changes and propose widening ones; `editor` and `admin` make every
/// change; `reader` is refused.
///
/// One exception to a widening change waiting for a person, the narrow agent allow: when `now` is
/// given, a person has turned on `AgentNarrowAllow`, and `requester` asks for itself below `editor`,
/// an `addRule`, or an `updateRule` of the requester's own agent rule, is made at once when the rule
/// that results is a narrow allow (`RuleDefinition.isNarrowAllow`) and no enabled rule that denies
/// or asks may cover the one connection it allows (`RuleDefinition.mayCover(narrowAllow:)`). Everything else stays a proposal. Without `now` the path
/// is closed.
package func authorize(
  _ change: PolicyChange, authority: CallerRole, requester: Caller, on state: PolicyState,
  at now: Date? = nil
) -> Authorization<AuthorizedChange> {
  switch authorize([change], authority: authority, requester: requester, on: state) {
  case .apply(let authorized):
    // One change in, one out: `authorize` below grants each change it is given.
    .apply(authorized[0])
  case .propose:
    if let now,
      allowsNarrowly(change, authority: authority, requester: requester, on: state, at: now)
    {
      .apply(
        AuthorizedChange(
          change: change, origin: .agent, createdBy: requester.identity.name,
          reason: .narrowAgentAllow))
    } else {
      .propose
    }
  case .refuse(let role): .refuse(requiredRole: role)
  case .protectedRule: .protectedRule
  }
}

/// Decides whether `changes`, asked for together by `requester`, are made on the authority of
/// `authority` as one unit: all of them are made, or all are filed in one proposal, or the caller
/// is refused; never some of them. The unit needs what its `effect` needs, as `authorize` for one
/// change does. The rules it makes have `origin` when it is set, such as `import`, and otherwise
/// the requester's: `agent` below editor, `user` from it.
///
/// Two things come before the effect, because the effect is truthful and still not enough:
/// removing an allow rule tightens, so one call could take DNS away, and a new deny rule
/// tightens, so a `high` deny with a built-in rule's own criteria would tie it and win.
///
/// - A change to a built-in rule other than switching it, `enabled`, is `protectedRule`, whoever
///   asks. Switching needs `editor`: below it the caller is refused, not given a proposal.
/// - Below `editor`, a change that leaves a rule of priority `high` in force, whatever its action,
///   is proposed. A `normal` rule cannot outrank a `high` built-in one.
package func authorize(
  _ changes: [PolicyChange], authority: CallerRole, requester: Caller, origin: RuleOrigin? = nil,
  on state: PolicyState
) -> Authorization<[AuthorizedChange]> {
  var needed: CallerRole =
    switch effect(of: changes, on: state) {
    case .tightening: .agent
    case .widening: .editor
    }
  let touches = changes.map { builtInTouch(of: $0, on: state) }
  if touches.contains(.rewrite) { return .protectedRule }
  if touches.contains(.switching) {
    guard authority >= .editor else { return .refuse(requiredRole: .editor) }
    needed = .editor
  }
  if changes.contains(where: { leavesHighRule($0, on: state) }) { needed = .editor }
  guard authority >= needed else {
    return authority >= .agent ? .propose : .refuse(requiredRole: .agent)
  }
  return .apply(
    changes.map { change in
      AuthorizedChange(
        change: change, origin: origin ?? (requester.role >= .editor ? .user : .agent),
        createdBy: requester.identity.name)
    })
}

/// How a change touches the built-in rules.
private enum BuiltInTouch {
  case none
  /// Only `enabled` of a built-in rule.
  case switching
  /// Removes a built-in rule or sets anything of it but `enabled`.
  case rewrite
}

private func builtInTouch(of change: PolicyChange, on state: PolicyState) -> BuiltInTouch {
  switch change {
  case .removeRule(let id, _):
    return state.builtIn.contains(id) ? .rewrite : .none
  case .updateRule(let id, _, let set):
    guard state.builtIn.contains(id) else { return .none }
    return set.definition == nil && set.lifetime == nil && set.notes == nil ? .switching : .rewrite
  case .addRule, .setMode, .pauseFilter, .resumeFilter, .setAgentAccess, .setAgentNarrowAllow:
    return .none
  }
}

/// Whether `change` leaves an enabled rule of priority `high` in force: a new one, or an update
/// whose result is one. Disabling is not, and a rule that is not there is not classified here.
private func leavesHighRule(_ change: PolicyChange, on state: PolicyState) -> Bool {
  switch change {
  case .addRule(let new):
    return new.definition.priority == .high
  case .updateRule(let id, _, let set):
    guard let rule = state.rule(id: id) else { return false }
    let updated = set.applied(to: rule)
    return updated.definition.priority == .high && updated.enabled
  case .removeRule, .setMode, .pauseFilter, .resumeFilter, .setAgentAccess,
    .setAgentNarrowAllow:
    return false
  }
}

/// Whether `change` is one an agent may make on its own: see `authorize`. Fails closed: anything
/// not listed here is not.
private func allowsNarrowly(
  _ change: PolicyChange, authority: CallerRole, requester: Caller, on state: PolicyState,
  at now: Date
) -> Bool {
  // The caller asks for itself, as an agent, and is below the roles that may widen anything.
  guard state.agentNarrowAllow == .on, authority == requester.role, authority >= .agent,
    authority < .editor
  else { return false }
  let definition: RuleDefinition
  let lifetime: RuleLifetime
  switch change {
  case .addRule(let new):
    definition = new.definition
    lifetime = new.lifetime
  case .updateRule(let id, let ifRevision, let set):
    // Only a rule this requester made as an agent: a person's rule is never rewritten this way.
    guard let rule = state.rule(id: id), !state.builtIn.contains(id), rule.revision == ifRevision,
      rule.origin == .agent, rule.createdBy == requester.identity.name
    else { return false }
    let updated = set.applied(to: rule)
    definition = updated.definition
    lifetime = updated.lifetime
  case .removeRule, .setMode, .pauseFilter, .resumeFilter, .setAgentAccess, .setAgentNarrowAllow:
    return false
  }
  guard definition.isNarrowAllow(lifetime: lifetime, at: now) else { return false }
  return !isHeldBack(definition, on: state, at: now)
}

/// Whether an enabled rule that denies or asks, and has not ended, may cover the one connection
/// `definition`, a narrow allow, lets through. A narrow allow ranks above a broader deny rule, so
/// without this an agent could undo a block a person made. Conservative, as
/// `RuleDefinition.mayCover(narrowAllow:)` is: a rule about a path, a helper, or the other of name
/// and address counts, and so does a rule of another profile.
private func isHeldBack(_ definition: RuleDefinition, on state: PolicyState, at now: Date) -> Bool {
  state.allRules.contains { rule in
    guard rule.definition.action != .allow, rule.enabled else { return false }
    if case .until(let end) = rule.lifetime, end <= now { return false }
    return rule.definition.mayCover(narrowAllow: definition)
  }
}
