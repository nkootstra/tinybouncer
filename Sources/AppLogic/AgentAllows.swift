import ControlAPI
import Foundation
import TinyBouncerCore

/// A narrow allow an agent made on its own (`AgentNarrowAllow`), as the popover lists it: what
/// it lets through, who asked, and when it ends. Every cell a caller chose, a program, a host
/// and the requester's name, is escaped and capped, as in `RuleWords`.
public struct AgentAllow: Identifiable, Hashable, Sendable {
  /// The rule's id.
  public let id: UUID
  /// The rule's revision as it was made: undoing it names this, so a rule changed since is not
  /// removed unseen.
  public let revision: Int
  public let program: String
  public let remote: String
  public let traffic: String
  public let ends: Date
  /// The requester's name as the extension verified it.
  public let requester: String

  init(rule: Rule, ends: Date, requester: String) {
    id = rule.id
    revision = rule.revision
    program = shown(RuleWords.process(rule.definition.process), limit: RuleWords.identifyingLimit)
    remote = shown(RuleWords.remote(rule.definition.remote), limit: RuleWords.identifyingLimit)
    traffic = RuleWords.traffic(rule.definition)
    self.ends = ends
    self.requester = shown(requester, limit: 40)
  }

  /// How long it still lasts, in the app's words.
  public func remaining(at now: Date) -> String {
    let seconds = ends.timeIntervalSince(now)
    if seconds <= 0 { return "ended" }
    if seconds < 60 { return "less than a minute left" }
    return "\(Int((seconds / 60).rounded(.up))) min left"
  }

  /// What the rule lets through, in one line: `program may reach remote (traffic)`.
  public var sentence: String {
    "\(program) may reach \(remote) (\(traffic))"
  }
}

/// Which of the agent's rules were made on its own, found with the fewest reads. A rule an agent
/// made is either a narrow allow the service made at once or one a person approved, which keeps
/// the agent's provenance; only the audit log tells them apart, as the entry of the first has the
/// reason `narrowAgentAllow`. So the app reads the agent's enabled rules, which is cheap, and the
/// audit log only for a rule it has not placed yet, since the answer for a rule at one revision
/// never changes. A narrow allow lasts at most an hour, so its entry is at most that old.
public struct AgentAllowTracker: Hashable, Sendable {
  private struct Key: Hashable {
    let id: UUID
    let revision: Int
  }

  private var placed: [Key: AgentAllow?] = [:]

  public init() {}

  /// The most pages of the audit log one read follows.
  public static let auditPages = 5
  /// How far back in the audit log a narrow allow's entry can be, with some slack for the clock.
  public static let lookback: TimeInterval = NarrowAllow.maximumLifetime + 300

  /// The rules worth placing: enabled allow rules of the agent that end by themselves, later than
  /// `now`.
  static func candidates(in rules: [Rule], at now: Date) -> [Rule] {
    rules.filter { rule in
      guard rule.origin == .agent, rule.enabled, rule.definition.action == .allow,
        case .until(let end) = rule.lifetime
      else { return false }
      return end > now
    }
  }

  /// Whether the audit log must be read to place `rules` at `now`.
  public func needsAudit(for rules: [Rule], at now: Date) -> Bool {
    Self.candidates(in: rules, at: now).contains {
      placed[Key(id: $0.id, revision: $0.revision)] == nil
    }
  }

  /// Places the candidates among `rules` with `entries`, the audit log since `AgentAllowTracker.lookback`
  /// before `now`. `complete` is false when older entries may exist, in which case a rule found in
  /// none of them stays unplaced and is looked for again, not taken for a person's.
  public mutating func place(
    _ rules: [Rule], among entries: [AuditEntry], complete: Bool, at now: Date
  ) {
    let candidates = Self.candidates(in: rules, at: now)
    let keys = Set(candidates.map { Key(id: $0.id, revision: $0.revision) })
    placed = placed.filter { keys.contains($0.key) }
    for rule in candidates {
      let key = Key(id: rule.id, revision: rule.revision)
      guard placed[key] == nil else { continue }
      let made = entries.first { entry in
        entry.reason == .known(.narrowAgentAllow) && entry.result == .known(.applied)
          && entry.after?.id == rule.id && entry.after?.revision == rule.revision
      }
      if let made, case .until(let end) = rule.lifetime {
        placed[key] = .some(AgentAllow(rule: rule, ends: end, requester: made.actor.identity.name))
      } else if complete {
        placed[key] = .some(nil)
      }
    }
  }

  /// The narrow allows in force at `now`, soonest to end first.
  public func active(in rules: [Rule], at now: Date) -> [AgentAllow] {
    Self.candidates(in: rules, at: now)
      .compactMap { placed[Key(id: $0.id, revision: $0.revision)] ?? nil }
      .sorted { ($0.ends, $0.id.uuidString) < ($1.ends, $1.id.uuidString) }
  }
}

/// Which narrow allows are new since the app last read them: told once each, the first read
/// included, since a person did not approve them.
public struct AgentAllowArrivals: Hashable, Sendable {
  private struct Key: Hashable {
    let id: UUID
    let revision: Int
  }

  private var seen: Set<Key> = []

  public init() {}

  /// The allows as read now, nil when they could not be; returns those not announced before.
  public mutating func read(_ allows: [AgentAllow]?) -> [AgentAllow] {
    guard let allows else { return [] }
    let fresh = allows.filter { !seen.contains(Key(id: $0.id, revision: $0.revision)) }
    seen.formUnion(fresh.map { Key(id: $0.id, revision: $0.revision) })
    return fresh
  }
}

/// A system notification about narrow allows, in the app's words. The title is always the app's
/// own; the body names the program, the host, the port and how long, escaped, and the requester as
/// the extension verified it. It offers one action, Undo, which removes the rule: tightening, so it
/// asks for no Touch ID.
public struct AgentAllowNotice: Hashable, Sendable {
  /// The most allows announced one by one; more arriving at once share one notice.
  public static let separateLimit = 3

  /// The rule an Undo removes, and the revision it was made at; nil for a notice about several.
  public let rule: UUID?
  public let revision: Int?
  public let title: String
  public let body: String

  /// What an Undo from a notification says when it did not work, in the app's own words.
  public static func undoFailed(message: String) -> AgentAllowNotice {
    AgentAllowNotice(
      rule: nil, revision: nil, title: "The agent's allow was not undone", body: message)
  }

  public static func notices(for arrivals: [AgentAllow], now: Date) -> [AgentAllowNotice] {
    guard !arrivals.isEmpty else { return [] }
    guard arrivals.count <= separateLimit else {
      return [
        AgentAllowNotice(
          rule: nil, revision: nil,
          title: "\(arrivals.count) agent allows were made without asking you",
          body: "Open the Tiny Bouncer menu to see what each lets through and to undo it.")
      ]
    }
    return arrivals.map { allow in
      AgentAllowNotice(
        rule: allow.id, revision: allow.revision,
        title: "An agent allowed a connection without asking you",
        body: allow.sentence + ", " + allow.remaining(at: now) + ". Requested by, as the "
          + "extension verified it: " + allow.requester)
    }
  }
}

extension ControlSession {
  /// The agent's enabled rules: one call, `listRules`.
  public func agentRules() async -> Result<[Rule], ControlError> {
    await call { client in try await client.rules(query: RuleQuery(origin: .agent, enabled: true)) }
  }

  /// The audit log of the last hour or so, for `AgentAllowTracker.place`: one call, `listAudit`,
  /// and whether it reaches back far enough to be all there is.
  public func recentAudit(at now: Date) async -> Result<
    (entries: [AuditEntry], complete: Bool), ControlError
  > {
    await call { client in
      var entries: [AuditEntry] = []
      var before: UUID?
      for _ in 0..<AgentAllowTracker.auditPages {
        let read = try await client.audit(
          query: AuditQuery(
            since: now.addingTimeInterval(-AgentAllowTracker.lookback),
            limit: AuditQuery.maximumLimit, before: before))
        entries += read.entries
        guard let next = read.page.nextBefore else { return (entries, true) }
        before = next
      }
      return (entries, false)
    }
  }

  /// Removes the narrow allow `allow`: one call, `removeRule`, at the revision it was made at. It
  /// only takes traffic away, so it needs no more proof than the click.
  public func undo(_ allow: AgentAllow) async -> DecisionOutcome {
    await undo(rule: allow.id, revision: allow.revision)
  }

  /// `undo(_:)` for a rule named by a notification.
  public func undo(rule id: UUID, revision: Int) async -> DecisionOutcome {
    switch await call({ client in try await client.removeRule(id: id, ifRevision: revision) }) {
    case .success(let outcome):
      if outcome.status == .known(.applied) {
        return DecisionOutcome(succeeded: true, message: "Undone: the agent's allow is removed.")
      }
      return DecisionOutcome(
        succeeded: false, message: "The extension did not remove it; look at the Rules tab.")
    case .failure(.notFound):
      return DecisionOutcome(succeeded: true, message: "It is gone already.")
    case .failure(.revisionConflict):
      return DecisionOutcome(
        succeeded: false, message: "The rule changed since; look at the Rules tab.")
    case .failure(let error):
      return DecisionOutcome(
        succeeded: false, message: "Not undone. " + ControlErrorText.sentence(error))
    }
  }
}
