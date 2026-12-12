import Foundation
import TinyBouncerCore

/// Why the rules gave a flow the verdict they did, as a class the log and the counters use.
public enum PolicyReason: String, Hashable, Sendable, Codable, CaseIterable {
  /// No policy has been published yet.
  case noPolicy
  /// The policy service could not read its store; everything is allowed.
  case storeUnavailable
  /// Filtering is off, or paused, by the policy.
  case filterOff
  case filterPaused
  /// A deny rule matched: the one verdict that drops a flow, and only while enforcing.
  case denyRule
  /// An allow rule matched.
  case allowRule
  /// The verdict is `ask`, from an ask rule or from `alert` mode. While shadowing, or before the
  /// flow is held for an answer, this is the reason: the flow is allowed, and the line says what
  /// would have been asked.
  case ask
  /// No rule decided, or an ask rule did, and the mode said allow.
  case modeAllow
  /// No rule decided, or an ask rule did, and the mode said deny. Allowed: in this release only a
  /// rule drops a flow, as tightening the mode needs no person's approval and would otherwise let
  /// one call cut the network.
  case modeDeny
  /// The system gave no direction, or a protocol the rules cannot name, so the rules were not
  /// asked and the flow is allowed.
  case notDecidable
  /// A rule names processes and the flow was not looked up for want of room (the queue or the
  /// held flows were full); allowed without asking the rules. Counted as `overflow=`.
  case noIdentityInTime
  /// The filter stopped, or started again, while the flow was held; allowed.
  case stopped
  /// The verdict is `ask`, the stage is `enforce`, and no app is connected to ask a person, so
  /// the flow is allowed unasked.
  case noAppToAsk
  /// The verdict is `ask` and the flow could not be held for an answer: its program is not
  /// identified, it cannot be paused, the place was asked about lately and nobody answered, too
  /// many alerts or held flows are open; allowed unasked.
  case askNotHeld
  /// The flow was held for a person's answer, which did not come in time: allowed
  /// (`AlertPolicy.onNoAnswer`).
  case noAnswer
  /// The person answered the alert the flow was held for: allow.
  case answeredAllow
  /// The person answered the alert the flow was held for: deny. The flow is dropped.
  case answeredDeny
}

/// What the rules decided for one flow: the verdict, the rule behind it, why, and whether the
/// filter drops the flow for it.
public struct PolicyOutcome: Hashable, Sendable, Codable {
  /// The rules' verdict; nil when they were not asked.
  public var verdict: Evaluation.Verdict?
  /// The rule that decided, if one did.
  public var ruleID: UUID?
  public var reason: PolicyReason
  public var stage: EnforcementStage
  /// Whether the filter drops the flow: only for a deny rule while enforcing.
  public var drops: Bool

  public init(
    verdict: Evaluation.Verdict?, ruleID: UUID? = nil, reason: PolicyReason,
    stage: EnforcementStage, drops: Bool = false
  ) {
    self.verdict = verdict
    self.ruleID = ruleID
    self.reason = reason
    self.stage = stage
    self.drops = drops
  }

  /// Allowed without asking the rules, for `reason`.
  public static func allowed(_ reason: PolicyReason, stage: EnforcementStage) -> PolicyOutcome {
    PolicyOutcome(verdict: nil, reason: reason, stage: stage)
  }

  /// What `policy` decides for `connection` at `now`, as one `evaluate`. Nil `policy` allows
  /// everything (`noPolicy`), as does a degraded one; nil `connection` is a flow the rules cannot
  /// describe (`notDecidable`).
  public static func decide(
    _ connection: ConnectionAttempt?, policy: FlowPolicy?, stage: EnforcementStage, at now: Date
  ) -> PolicyOutcome {
    guard let policy else { return .allowed(.noPolicy, stage: stage) }
    guard !policy.storeUnavailable else { return .allowed(.storeUnavailable, stage: stage) }
    guard let connection else { return .allowed(.notDecidable, stage: stage) }
    return PolicyOutcome(policy.snapshot.evaluate(connection, at: now), stage: stage)
  }

  /// What `policy` decides for a flow with `facts` opened by `process`. With no `process`, as when
  /// the lookup failed or came too late, the flow is an unidentified program: the rules that name
  /// no process apply to it, such as a deny for a host, and the rules that name one do not match.
  /// `risky` is what `ProgramRisk` said of the lookup, false when there was none.
  public static func decide(
    _ facts: FlowFacts, by process: ProcessIdentity?, risky: Bool = false, policy: FlowPolicy?,
    stage: EnforcementStage, at now: Date
  ) -> PolicyOutcome {
    decide(
      facts.connection(by: process ?? .unidentified, risky: risky), policy: policy, stage: stage,
      at: now)
  }

  /// What a flow gets when it was not looked up at all, because the lookup queue or the held flows
  /// were full: allowed with `noIdentityInTime` without asking the rules when a rule names a
  /// process, as the program is then unknown for want of capacity, not for want of an identity;
  /// otherwise the program is irrelevant and the rules decide.
  public static func decideUnlooked(
    _ facts: FlowFacts, policy: FlowPolicy?, stage: EnforcementStage, at now: Date
  ) -> PolicyOutcome {
    if policy?.needsProgram(at: now) == true {
      return .allowed(.noIdentityInTime, stage: stage)
    }
    return decide(facts, by: nil, policy: policy, stage: stage, at: now)
  }

  /// The outcome of `evaluation`: a deny rule drops the flow while enforcing; every other verdict
  /// allows it, `ask` and a deny that comes from the mode included.
  public init(_ evaluation: Evaluation, stage: EnforcementStage) {
    var ruleID: UUID?
    let reason: PolicyReason
    switch evaluation.reason {
    case .filterOff:
      reason = .filterOff
    case .filterPaused:
      reason = .filterPaused
    case .rule(let decision):
      ruleID = decision.winner?.ruleID
      switch (decision.winner?.definition.action, evaluation.verdict) {
      case (.deny, _): reason = .denyRule
      case (.allow, _): reason = .allowRule
      case (_, .ask): reason = .ask
      case (_, .allow): reason = .modeAllow
      case (_, .deny): reason = .modeDeny
      }
    case .noRule:
      switch evaluation.verdict {
      case .ask: reason = .ask
      case .allow: reason = .modeAllow
      case .deny: reason = .modeDeny
      }
    }
    self.init(
      verdict: evaluation.verdict, ruleID: ruleID, reason: reason, stage: stage,
      drops: stage == .enforce && reason == .denyRule && evaluation.verdict == .deny)
  }
}
