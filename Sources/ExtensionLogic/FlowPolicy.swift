import Foundation
import Synchronization
import TinyBouncerCore

/// Whether the rules decide what happens to a flow, or only what the log says would happen.
public enum EnforcementStage: String, Hashable, Sendable, Codable, CaseIterable {
  /// The development filter decides as before; the rules' verdict is only logged beside it.
  case shadow
  /// A deny rule drops the flows it matches, and the development filter is retired.
  case enforce

  /// The stage a build asks for in its Info.plist: `enforce` only for a boolean true or the text
  /// `YES` or `true`, which is how a build setting arrives; anything else, a missing key included,
  /// is `shadow`.
  public init(infoValue: Any?) {
    switch infoValue {
    case let flag as Bool: self = flag ? .enforce : .shadow
    case let text as String: self = ["YES", "true"].contains(text) ? .enforce : .shadow
    default: self = .shadow
    }
  }
}

/// What the filter decides flows from: the rules in force with the mode and the filter state, and
/// whether the policy service could read its store.
public struct FlowPolicy: Sendable {
  public let snapshot: PolicySnapshot
  /// The service could not read its store and runs degraded: `snapshot` says nothing about what a
  /// person wants, so every flow is allowed.
  public let storeUnavailable: Bool

  public init(snapshot: PolicySnapshot, storeUnavailable: Bool) {
    self.snapshot = snapshot
    self.storeUnavailable = storeUnavailable
  }

  /// Whether the verdict at `now` can depend on the program behind a flow: a rule names one, or
  /// the mode asks about risky programs only (`alertOnRisk`), and the rules are asked at all (the
  /// store was read, and filtering is neither off nor paused). Only then is a flow worth holding
  /// for its lookup.
  public func needsProgram(at now: Date) -> Bool {
    !storeUnavailable && (snapshot.namesProcesses || snapshot.readsProgramRisk)
      && snapshot.filters(at: now)
  }
}

/// The latest `FlowPolicy` and the enforcement stage, where the flow path reads them without
/// waiting: the policy service publishes into it from its own thread, and a read takes a lock
/// only long enough to copy two values.
///
/// It starts empty, which allows everything and logs `noPolicy`, until a policy is published.
public final class PolicySnapshotHolder: Sendable {
  private let state: Mutex<(policy: FlowPolicy?, stage: EnforcementStage)>

  public init(stage: EnforcementStage = .shadow) {
    state = Mutex((nil, stage))
  }

  /// The policy, nil until one is published, and the stage.
  public var current: (policy: FlowPolicy?, stage: EnforcementStage) {
    state.withLock { $0 }
  }

  /// Replaces the policy; the next flow is decided from it.
  public func publish(_ policy: FlowPolicy) {
    state.withLock { $0.policy = policy }
  }

  /// Switches between logging the rules' verdict and enforcing it, for flows from now on.
  public func setStage(_ stage: EnforcementStage) {
    state.withLock { $0.stage = stage }
  }
}
