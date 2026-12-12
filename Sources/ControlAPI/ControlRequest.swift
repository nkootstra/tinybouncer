import Foundation
import TinyBouncerCore

/// The name of a Control API call, as it appears in a request's `call` field and in
/// `ServiceCapabilities`.
public enum ControlCall: String, Hashable, Sendable, Codable, CaseIterable {
  case getStatus
  case getVersion
  case getCapabilities
  case listRules
  case getRule
  case addRule
  case removeRule
  case updateRule
  case listProposals
  case getProposal
  case approveProposal
  case rejectProposal
  case listAudit
  case setMode
  case pauseFilter
  case resumeFilter
  case explainVerdict
  case exportRules
  case importRules
  case setAgentAccess
  case setAgentNarrowAllow
  case listAlerts
  case answerAlert

  /// The least powerful role allowed to make this call.
  public var minimumRole: CallerRole {
    switch self {
    case .getStatus, .getVersion, .getCapabilities, .listRules, .getRule, .listProposals,
      .getProposal, .listAudit, .explainVerdict, .exportRules:
      .reader
    // Whether the change is made or filed as a proposal is the write gate's decision.
    case .addRule, .removeRule, .updateRule, .setMode, .pauseFilter, .resumeFilter, .importRules,
      .setAgentAccess, .setAgentNarrowAllow:
      .agent
    // A person's decision: only roles that may make any change on their own may make it.
    case .approveProposal, .rejectProposal: .editor
    // A person's decision, and not the CLI's: a terminal alone never proves one, so only the
    // role the app's signature gets may list or answer connection alerts.
    case .listAlerts, .answerAlert: .admin
    }
  }
}

/// A call to the Control API with its parameters.
///
/// On the wire: an object whose `call` field names the call, next to that call's parameters, such
/// as `{"call": "getRule", "id": "…"}`. Decoding refuses fields the call does not define, so a
/// request cannot carry a role or anything else the service would have to ignore. No request
/// carries a `Rule` record, which is read tolerantly; a rule a client sends is a `RuleDefinition`.
public enum ControlRequest: Hashable, Sendable {
  case getStatus
  case getVersion
  case getCapabilities
  /// The rules that pass `query`, oldest first; rules created in the same second are ordered by
  /// id, so the same rules always list in the same order.
  case listRules(RuleQuery)
  case getRule(id: UUID)
  /// Adds `rule`, or files it as a proposal for a person when it would widen access and the
  /// caller may not do that on its own. `rationale` says why, for the person who reads the
  /// proposal. With `dryRun` the service only says what it would do and changes nothing.
  ///
  /// On the wire the rule's keys sit next to `call`; `lifetime`, `enabled`, `notes`,
  /// `rationale` and `dryRun` may be left out and default to `forever`, `true`, empty, empty and
  /// `false`.
  case addRule(NewRule, rationale: String = "", dryRun: Bool = false)
  /// Removes the rule `id` while its `revision` is still `ifRevision`, or files the removal as a
  /// proposal when it would widen access, as `addRule` does. `ifRevision` is required: nobody
  /// removes a rule they have not seen. `rationale` and `dryRun` may be left out, as in `addRule`.
  case removeRule(id: UUID, ifRevision: Int, rationale: String = "", dryRun: Bool = false)
  /// Sets what `set` names on the rule `id` while its `revision` is still `ifRevision`, or files
  /// the update as a proposal when it would widen access, as `addRule` does. `set.definition`
  /// replaces the whole definition. A successful update raises the revision by one.
  case updateRule(
    id: UUID, ifRevision: Int, set: RuleUpdate, rationale: String = "", dryRun: Bool = false)
  /// The proposals that pass `query`, oldest first; proposals filed in the same second are
  /// ordered by id. A pending proposal whose `expiresAt` has come is reported as expired.
  case listProposals(ProposalQuery)
  case getProposal(id: UUID)
  /// Makes every change of a pending proposal, or none, on the approver's authority; the rules it
  /// adds keep the provenance of the caller that asked.
  case approveProposal(id: UUID)
  /// Closes a pending proposal without changing anything.
  case rejectProposal(id: UUID)
  /// The audit entries that pass `query`, newest first.
  case listAudit(AuditQuery)
  /// Sets what happens to a connection no rule covers, or files the change as a proposal when it
  /// would let more through, as `addRule` does: `silentDeny` lets least through, then `alert`,
  /// then `alertOnRisk`, then `silentAllow`. Setting the mode the firewall has already is `invalidRequest`.
  /// `rationale` and `dryRun` may be left out, as in `addRule`.
  case setMode(OperationMode, rationale: String = "", dryRun: Bool = false)
  /// Stops filtering for `minutes`, from 1 to `PolicyChange.maximumPauseMinutes`, after which it
  /// resumes by itself, or files the pause as a proposal: while paused every connection is
  /// allowed, so a pause always waits for a person unless the caller may widen. The service
  /// computes the end from its own clock, in whole seconds, when the pause is made. Pausing while
  /// paused sets a new end. Pausing a filter that is `off` is `invalidRequest`.
  ///
  /// No call turns the filter `off`: that state belongs to the system extension's lifecycle, such
  /// as the user disabling the extension, not to the policy.
  case pauseFilter(minutes: Int, rationale: String = "", dryRun: Bool = false)
  /// Ends a pause now. It can only take traffic away, so it is made at once for an `agent`.
  /// Resuming a filter that is not paused, `off` included, is `invalidRequest`.
  case resumeFilter(rationale: String = "", dryRun: Bool = false)
  /// What the firewall would decide for `connection` now, and why. It reads only: it changes
  /// nothing and records nothing. On the wire the description sits under `connection`, so that a
  /// later version can explain a recorded connection under another key instead.
  case explainVerdict(connection: DescribedConnection)
  /// The rules as a rules file, to share or keep, with the ids of the rules a file cannot hold.
  /// See `RulesExport`.
  case exportRules
  /// Adds the rules of `file` that are not there yet, all in one step through the write gate, or
  /// files them all as one proposal when one of them would widen access and the caller may not do
  /// that on its own, as `addRule` does; never some of them. It never removes or changes a rule.
  ///
  /// An entry whose definition, lifetime and enabled state a rule has already, or an earlier entry
  /// has, is skipped and counted. An entry whose definition a rule has, or an earlier entry has,
  /// with another lifetime or enabled state refuses the whole import: `alreadyExists`, or
  /// `invalidRequest` within the file. So does a file with nothing new, notes beyond
  /// `NewRule.maximumNotesLength`, or more rules than the service keeps. The rules made have
  /// origin `import`. `rationale` and `dryRun` may be left out, as in `addRule`; the request,
  /// file included, must fit in the service's request size.
  case importRules(RulesFile, rationale: String = "", dryRun: Bool = false)
  /// Turns agent access off, at once for any caller from `agent` up, or on, which a person makes
  /// and anyone else files as a proposal. Setting the value in force is `invalidRequest`.
  /// `rationale` and `dryRun` may be left out, as in `addRule`. See `AgentAccess`.
  case setAgentAccess(AgentAccess, rationale: String = "", dryRun: Bool = false)
  /// Turns off that agents may allow narrowly on their own, at once for any caller from `agent`
  /// up, or on, which a person makes and anyone else files as a proposal. Setting the value in
  /// force is `invalidRequest`. `rationale` and `dryRun` may be left out, as in `addRule`. See
  /// `AgentNarrowAllow`.
  case setAgentNarrowAllow(AgentNarrowAllow, rationale: String = "", dryRun: Bool = false)
  /// The connection alerts the system extension holds flows for, oldest first, missed ones
  /// included.
  case listAlerts
  /// Answers the open or missed alert `id` with `answer`: builds the rule it names from the
  /// alert's own facts, makes it through the write gate on the caller's authority, publishes the
  /// policy, and tells the extension what verdict the held flows get. `once` makes no rule.
  /// `presenceChecked` says the client checked that a person is there; an answer for which
  /// `AlertChoice.needsPresence` holds is `invalidRequest` without it. The service records the
  /// claim and cannot check it. An alert that is not there, as when it timed out and was dropped
  /// or the extension restarted, is `notFound`.
  case answerAlert(id: UUID, answer: AlertChoice, presenceChecked: Bool = false)

  public var call: ControlCall {
    switch self {
    case .getStatus: .getStatus
    case .getVersion: .getVersion
    case .getCapabilities: .getCapabilities
    case .listRules: .listRules
    case .getRule: .getRule
    case .addRule: .addRule
    case .removeRule: .removeRule
    case .updateRule: .updateRule
    case .listProposals: .listProposals
    case .getProposal: .getProposal
    case .approveProposal: .approveProposal
    case .rejectProposal: .rejectProposal
    case .listAudit: .listAudit
    case .setMode: .setMode
    case .pauseFilter: .pauseFilter
    case .resumeFilter: .resumeFilter
    case .explainVerdict: .explainVerdict
    case .exportRules: .exportRules
    case .importRules: .importRules
    case .setAgentAccess: .setAgentAccess
    case .setAgentNarrowAllow: .setAgentNarrowAllow
    case .listAlerts: .listAlerts
    case .answerAlert: .answerAlert
    }
  }

  public var minimumRole: CallerRole { call.minimumRole }

  /// Whether a caller with `role` may make this request: the only role check a call needs.
  public func isPermitted(role: CallerRole) -> Bool {
    role >= minimumRole
  }
}

extension ControlRequest: Codable {
  private enum CodingKeys: String, CodingKey {
    case call, query, id, definition, lifetime, enabled, notes, rationale, dryRun, ifRevision, set
    case mode, minutes, connection, file, agentAccess, agentNarrowAllow, answer, presenceChecked
  }

  private static func key(_ key: NewRule.CodingKeys) -> CodingKeys {
    switch key {
    case .definition: .definition
    case .lifetime: .lifetime
    case .enabled: .enabled
    case .notes: .notes
    }
  }

  /// Throws `ControlError.unsupportedCall` for a call this version does not know before reading
  /// anything else, since that call may define fields this version does not know either.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let name = try container.decode(String.self, forKey: .call)
    guard let call = ControlCall(rawValue: name) else {
      // Capped, because the name goes back to the caller and into logs.
      throw ControlError.unsupportedCall(
        call: String(String.UnicodeScalarView(name.unicodeScalars.prefix(64))))
    }
    switch call {
    case .getStatus:
      try decoder.refuseKeys(except: [CodingKeys.call])
      self = .getStatus
    case .getVersion:
      try decoder.refuseKeys(except: [CodingKeys.call])
      self = .getVersion
    case .getCapabilities:
      try decoder.refuseKeys(except: [CodingKeys.call])
      self = .getCapabilities
    case .listRules:
      try decoder.refuseKeys(except: [CodingKeys.call, .query])
      self = .listRules(try container.decodeUnlessAbsent(RuleQuery.self, forKey: .query) ?? .init())
    case .getRule:
      try decoder.refuseKeys(except: [CodingKeys.call, .id])
      self = .getRule(id: try container.decode(UUID.self, forKey: .id))
    case .addRule:
      try decoder.refuseKeys(
        except: [CodingKeys.call, .rationale, .dryRun] + NewRule.CodingKeys.allCases.map(Self.key))
      self = .addRule(
        try NewRule(from: container, keys: Self.key),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .removeRule:
      try decoder.refuseKeys(except: [CodingKeys.call, .id, .ifRevision, .rationale, .dryRun])
      self = .removeRule(
        id: try container.decode(UUID.self, forKey: .id),
        ifRevision: try container.decode(Int.self, forKey: .ifRevision),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .updateRule:
      try decoder.refuseKeys(
        except: [CodingKeys.call, .id, .ifRevision, .set, .rationale, .dryRun])
      self = .updateRule(
        id: try container.decode(UUID.self, forKey: .id),
        ifRevision: try container.decode(Int.self, forKey: .ifRevision),
        set: try container.decode(RuleUpdate.self, forKey: .set),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .listProposals:
      try decoder.refuseKeys(except: [CodingKeys.call, .query])
      self = .listProposals(
        try container.decodeUnlessAbsent(ProposalQuery.self, forKey: .query) ?? .init())
    case .getProposal:
      try decoder.refuseKeys(except: [CodingKeys.call, .id])
      self = .getProposal(id: try container.decode(UUID.self, forKey: .id))
    case .approveProposal:
      try decoder.refuseKeys(except: [CodingKeys.call, .id])
      self = .approveProposal(id: try container.decode(UUID.self, forKey: .id))
    case .rejectProposal:
      try decoder.refuseKeys(except: [CodingKeys.call, .id])
      self = .rejectProposal(id: try container.decode(UUID.self, forKey: .id))
    case .listAudit:
      try decoder.refuseKeys(except: [CodingKeys.call, .query])
      self = .listAudit(
        try container.decodeUnlessAbsent(AuditQuery.self, forKey: .query) ?? .init())
    case .setMode:
      try decoder.refuseKeys(except: [CodingKeys.call, .mode, .rationale, .dryRun])
      self = .setMode(
        try container.decode(OperationMode.self, forKey: .mode),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .pauseFilter:
      try decoder.refuseKeys(except: [CodingKeys.call, .minutes, .rationale, .dryRun])
      self = .pauseFilter(
        minutes: try container.decode(Int.self, forKey: .minutes),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .resumeFilter:
      try decoder.refuseKeys(except: [CodingKeys.call, .rationale, .dryRun])
      self = .resumeFilter(
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .explainVerdict:
      try decoder.refuseKeys(except: [CodingKeys.call, .connection])
      self = .explainVerdict(
        connection: try container.decode(DescribedConnection.self, forKey: .connection))
    case .exportRules:
      try decoder.refuseKeys(except: [CodingKeys.call])
      self = .exportRules
    case .importRules:
      try decoder.refuseKeys(except: [CodingKeys.call, .file, .rationale, .dryRun])
      self = .importRules(
        try container.decode(RulesFile.self, forKey: .file),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .setAgentAccess:
      try decoder.refuseKeys(except: [CodingKeys.call, .agentAccess, .rationale, .dryRun])
      self = .setAgentAccess(
        try container.decode(AgentAccess.self, forKey: .agentAccess),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .setAgentNarrowAllow:
      try decoder.refuseKeys(except: [CodingKeys.call, .agentNarrowAllow, .rationale, .dryRun])
      self = .setAgentNarrowAllow(
        try container.decode(AgentNarrowAllow.self, forKey: .agentNarrowAllow),
        rationale: try container.decodeUnlessAbsent(String.self, forKey: .rationale) ?? "",
        dryRun: try container.decodeUnlessAbsent(Bool.self, forKey: .dryRun) ?? false)
    case .listAlerts:
      try decoder.refuseKeys(except: [CodingKeys.call])
      self = .listAlerts
    case .answerAlert:
      try decoder.refuseKeys(except: [CodingKeys.call, .id, .answer, .presenceChecked])
      self = .answerAlert(
        id: try container.decode(UUID.self, forKey: .id),
        answer: try container.decode(AlertChoice.self, forKey: .answer),
        presenceChecked: try container.decodeUnlessAbsent(Bool.self, forKey: .presenceChecked)
          ?? false)
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(call, forKey: .call)
    switch self {
    case .getStatus, .getVersion, .getCapabilities, .exportRules, .listAlerts:
      break
    case .listRules(let query):
      try container.encode(query, forKey: .query)
    case .getRule(let id):
      try container.encode(id, forKey: .id)
    case .addRule(let rule, let rationale, let dryRun):
      try rule.encode(to: &container, keys: Self.key)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .removeRule(let id, let ifRevision, let rationale, let dryRun):
      try container.encode(id, forKey: .id)
      try container.encode(ifRevision, forKey: .ifRevision)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .updateRule(let id, let ifRevision, let set, let rationale, let dryRun):
      try container.encode(id, forKey: .id)
      try container.encode(ifRevision, forKey: .ifRevision)
      try container.encode(set, forKey: .set)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .listProposals(let query):
      try container.encode(query, forKey: .query)
    case .getProposal(let id), .approveProposal(let id), .rejectProposal(let id):
      try container.encode(id, forKey: .id)
    case .listAudit(let query):
      try container.encode(query, forKey: .query)
    case .setMode(let mode, let rationale, let dryRun):
      try container.encode(mode, forKey: .mode)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .pauseFilter(let minutes, let rationale, let dryRun):
      try container.encode(minutes, forKey: .minutes)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .resumeFilter(let rationale, let dryRun):
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .explainVerdict(let connection):
      try container.encode(connection, forKey: .connection)
    case .importRules(let file, let rationale, let dryRun):
      try container.encode(file, forKey: .file)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .setAgentAccess(let access, let rationale, let dryRun):
      try container.encode(access, forKey: .agentAccess)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .setAgentNarrowAllow(let setting, let rationale, let dryRun):
      try container.encode(setting, forKey: .agentNarrowAllow)
      try container.encode(rationale, forKey: .rationale)
      try container.encode(dryRun, forKey: .dryRun)
    case .answerAlert(let id, let answer, let presenceChecked):
      try container.encode(id, forKey: .id)
      try container.encode(answer, forKey: .answer)
      try container.encode(presenceChecked, forKey: .presenceChecked)
    }
  }
}

/// Narrows `listRules` to the rules whose fields equal every criterion that is set. An empty
/// query passes every rule.
public struct RuleQuery: Hashable, Sendable {
  public var action: RuleAction?
  public var origin: RuleOrigin?
  public var enabled: Bool?

  public init(action: RuleAction? = nil, origin: RuleOrigin? = nil, enabled: Bool? = nil) {
    self.action = action
    self.origin = origin
    self.enabled = enabled
  }
}

extension RuleQuery: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case action, origin, enabled
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      action: try container.decodeUnlessAbsent(RuleAction.self, forKey: .action),
      origin: try container.decodeUnlessAbsent(RuleOrigin.self, forKey: .origin),
      enabled: try container.decodeUnlessAbsent(Bool.self, forKey: .enabled))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(action, forKey: .action)
    try container.encodeIfPresent(origin, forKey: .origin)
    try container.encodeIfPresent(enabled, forKey: .enabled)
  }
}

/// Narrows `listProposals` to the proposals whose fields equal every criterion that is set. An
/// empty query passes every proposal.
public struct ProposalQuery: Hashable, Sendable {
  public var status: ProposalStatus?

  public init(status: ProposalStatus? = nil) {
    self.status = status
  }
}

extension ProposalQuery: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case status
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(status: try container.decodeUnlessAbsent(ProposalStatus.self, forKey: .status))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(status, forKey: .status)
  }
}
