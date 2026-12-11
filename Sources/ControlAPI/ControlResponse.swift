import Foundation
import TinyBouncerCore

/// The result of a request that succeeded.
///
/// On the wire: an object with one key naming the kind of result, such as `{"rule": {…}}`.
public enum ControlResponse: Hashable, Sendable {
  /// The answer to `getStatus`.
  case status(FirewallStatus)
  /// The answer to `getVersion`.
  case version(ServiceVersion)
  /// The answer to `getCapabilities`.
  case capabilities(ServiceCapabilities)
  /// The answer to `listRules`.
  case rules([Rule])
  /// The answer to `getRule`.
  case rule(Rule)
  /// The answer to `addRule`, `removeRule` and `updateRule`.
  case change(ChangeOutcome)
  /// The answer to `listProposals`.
  case proposals([Proposal])
  /// The answer to `getProposal`.
  case proposal(Proposal)
  /// The answer to `approveProposal` and `rejectProposal`.
  case resolution(ProposalResolution)
  /// The answer to `listAudit`: the entries, and what `page` says about the part of the log they
  /// come from, under its own key beside them.
  case audit([AuditEntry], page: AuditPage = AuditPage())
  /// The answer to `explainVerdict`.
  case explanation(VerdictExplanation)
  /// The answer to `exportRules`.
  case export(RulesExport)
  /// The answer to `importRules`.
  case imported(ImportOutcome)
  /// The answer to `listAlerts`.
  case alerts([ConnectionAlert])
  /// The answer to `answerAlert`.
  case answered(AlertOutcome)
}

extension ControlResponse: Codable {
  // Visible to the package so the schema module builds one branch per key.
  package enum CodingKeys: String, CodingKey, CaseIterable {
    case status, version, capabilities, rules, rule, change, proposals, proposal, resolution
    case audit, explanation, export, alerts, answered
    case imported = "import"
  }

  /// What an answer may hold beside the key that names its kind.
  private enum CompanionKeys: String, CodingKey {
    case auditPage
  }

  /// Ignores keys it does not know; of those that name a kind of result, there must be exactly
  /// one.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    guard container.allKeys.count == 1, let key = container.allKeys.first else {
      throw DecodingError.dataCorrupted(
        .init(codingPath: decoder.codingPath, debugDescription: "Expected exactly one known key"))
    }
    switch key {
    case .status: self = .status(try container.decode(FirewallStatus.self, forKey: key))
    case .version: self = .version(try container.decode(ServiceVersion.self, forKey: key))
    case .capabilities:
      self = .capabilities(try container.decode(ServiceCapabilities.self, forKey: key))
    case .rules: self = .rules(try container.decode([Rule].self, forKey: key))
    case .rule: self = .rule(try container.decode(Rule.self, forKey: key))
    case .change: self = .change(try container.decode(ChangeOutcome.self, forKey: key))
    case .proposals: self = .proposals(try container.decode([Proposal].self, forKey: key))
    case .proposal: self = .proposal(try container.decode(Proposal.self, forKey: key))
    case .resolution:
      self = .resolution(try container.decode(ProposalResolution.self, forKey: key))
    case .audit:
      let page = try decoder.container(keyedBy: CompanionKeys.self)
        .decodeUnlessAbsent(AuditPage.self, forKey: .auditPage)
      self = .audit(
        try container.decode([AuditEntry].self, forKey: key), page: page ?? AuditPage())
    case .explanation:
      self = .explanation(try container.decode(VerdictExplanation.self, forKey: key))
    case .export: self = .export(try container.decode(RulesExport.self, forKey: key))
    case .imported: self = .imported(try container.decode(ImportOutcome.self, forKey: key))
    case .alerts: self = .alerts(try container.decode([ConnectionAlert].self, forKey: key))
    case .answered: self = .answered(try container.decode(AlertOutcome.self, forKey: key))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .status(let status): try container.encode(status, forKey: .status)
    case .version(let version): try container.encode(version, forKey: .version)
    case .capabilities(let capabilities): try container.encode(capabilities, forKey: .capabilities)
    case .rules(let rules): try container.encode(rules, forKey: .rules)
    case .rule(let rule): try container.encode(rule, forKey: .rule)
    case .change(let outcome): try container.encode(outcome, forKey: .change)
    case .proposals(let proposals): try container.encode(proposals, forKey: .proposals)
    case .proposal(let proposal): try container.encode(proposal, forKey: .proposal)
    case .resolution(let resolution): try container.encode(resolution, forKey: .resolution)
    case .audit(let entries, let page):
      try container.encode(entries, forKey: .audit)
      if page != AuditPage() {
        var companions = encoder.container(keyedBy: CompanionKeys.self)
        try companions.encode(page, forKey: .auditPage)
      }
    case .explanation(let explanation): try container.encode(explanation, forKey: .explanation)
    case .export(let export): try container.encode(export, forKey: .export)
    case .imported(let outcome): try container.encode(outcome, forKey: .imported)
    case .alerts(let alerts): try container.encode(alerts, forKey: .alerts)
    case .answered(let outcome): try container.encode(outcome, forKey: .answered)
    }
  }
}

/// What the firewall is doing right now.
///
/// A newer service may report a filter state, mode or health this version does not know; a client
/// reads it as `unknown` and ignores fields it does not know.
public struct FirewallStatus: Hashable, Sendable, Codable {
  public var filter: Open<FilterState>
  public var mode: Open<OperationMode>
  /// The profile whose rules apply next to the rules for every profile; nil when none is active.
  public var activeProfile: String?
  public var extensionHealth: Open<ExtensionHealth>
  /// Why the service could not read its saved policy and runs degraded, with no rules, in `alert`
  /// mode and refusing every change; left out when it could.
  public var storeIssue: Open<StoreIssue>?
  /// Whether the MCP server may use the Control API; `off` while `storeIssue` is set. Left out by
  /// a service older than the switch.
  public var agentAccess: Open<AgentAccess>?
  /// Whether agents may allow narrowly on their own; `off` while `storeIssue` is set. Left out by
  /// a service older than the setting.
  public var agentNarrowAllow: Open<AgentNarrowAllow>?
  /// What is wrong with the audit log while the rest of the saved policy was read and is in force;
  /// left out when nothing is.
  public var auditIssue: Open<AuditIssue>?
  /// The Control API version the service speaks.
  public let apiVersion: Int
  /// The Tiny Bouncer release, such as `0.1.0`.
  public var productVersion: String

  public init(
    filter: FilterState,
    mode: OperationMode,
    activeProfile: String? = nil,
    extensionHealth: ExtensionHealth,
    storeIssue: StoreIssue? = nil,
    agentAccess: AgentAccess? = nil,
    agentNarrowAllow: AgentNarrowAllow? = nil,
    auditIssue: AuditIssue? = nil,
    productVersion: String
  ) {
    self.filter = .known(filter)
    self.mode = .known(mode)
    self.activeProfile = activeProfile
    self.extensionHealth = .known(extensionHealth)
    self.storeIssue = storeIssue.map(Open.known)
    self.agentAccess = agentAccess.map(Open.known)
    self.agentNarrowAllow = agentNarrowAllow.map(Open.known)
    self.auditIssue = auditIssue.map(Open.known)
    self.apiVersion = ControlAPI.apiVersion
    self.productVersion = productVersion
  }
}

/// Whether the system extension that filters connections is working.
public enum ExtensionHealth: String, Hashable, Sendable, Codable, CaseIterable {
  case healthy
  /// Installed, but waiting for the user to allow it in System Settings.
  case needsUserApproval
  /// Running, but something keeps it from filtering as configured, such as unreadable rules.
  case degraded
}

extension FirewallStatus {
  private enum CodingKeys: String, CodingKey {
    case filter, mode, activeProfile, extensionHealth, storeIssue, agentAccess, auditIssue
    case agentNarrowAllow, apiVersion, productVersion
  }

  /// Ignores keys it does not know; refuses `null` for `storeIssue`, `agentAccess`,
  /// `agentNarrowAllow` and `auditIssue`, as the
  /// schema does, where a service with nothing to report leaves the key out.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    filter = try container.decode(Open<FilterState>.self, forKey: .filter)
    mode = try container.decode(Open<OperationMode>.self, forKey: .mode)
    activeProfile = try container.decodeIfPresent(String.self, forKey: .activeProfile)
    extensionHealth = try container.decode(Open<ExtensionHealth>.self, forKey: .extensionHealth)
    storeIssue = try container.decodeUnlessAbsent(Open<StoreIssue>.self, forKey: .storeIssue)
    agentAccess = try container.decodeUnlessAbsent(Open<AgentAccess>.self, forKey: .agentAccess)
    agentNarrowAllow = try container.decodeUnlessAbsent(
      Open<AgentNarrowAllow>.self, forKey: .agentNarrowAllow)
    auditIssue = try container.decodeUnlessAbsent(Open<AuditIssue>.self, forKey: .auditIssue)
    apiVersion = try container.decode(Int.self, forKey: .apiVersion)
    productVersion = try container.decode(String.self, forKey: .productVersion)
  }
}

/// Why the service could not read the file it keeps its rules, proposals and audit log in. It
/// leaves the file as it was for a person to look at. A newer service may add values.
public enum StoreIssue: String, Hashable, Sendable, Codable, CaseIterable {
  /// The file belongs to something else.
  case notOurs
  /// A newer release of Tiny Bouncer wrote it.
  case newer
  /// It is damaged, or holds something this release cannot read.
  case unreadable
}

/// What is wrong with the audit log of a service whose rules, proposals and settings were read
/// and are in force. Nothing is deleted or rewritten for it. A newer service may add values.
public enum AuditIssue: String, Hashable, Sendable, Codable, CaseIterable {
  /// Some entries cannot be read. The service keeps recording new ones, and `listAudit` counts
  /// those it meets in its answer's `auditPage.unreadable`.
  case unreadableEntries
}

/// Which release of Tiny Bouncer and of the Control API the service is.
public struct ServiceVersion: Hashable, Sendable, Codable {
  public let apiVersion: Int
  /// The Tiny Bouncer release, such as `0.1.0`.
  public var productVersion: String

  public init(productVersion: String) {
    self.apiVersion = ControlAPI.apiVersion
    self.productVersion = productVersion
  }
}

/// The calls this service supports, so a client can hide what it cannot do instead of failing.
///
/// Decoding drops call names this client does not know, which a newer service may list.
public struct ServiceCapabilities: Hashable, Sendable {
  public var calls: Set<ControlCall>

  public init(calls: Set<ControlCall>) {
    self.calls = calls
  }
}

extension ServiceCapabilities: Codable {
  private enum CodingKeys: String, CodingKey {
    case calls
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let names = try container.decode([String].self, forKey: .calls)
    calls = Set(names.compactMap(ControlCall.init(rawValue:)))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(ControlCall.allCases.filter(calls.contains), forKey: .calls)
  }
}

/// The rules as a rules file, and the ids of the rules a file cannot hold.
///
/// `file` holds every rule it can, enabled or not, in force or expired, sorted by the JSON of each
/// entry: the order of rules decides nothing, so the same rules always give the same file, however
/// they were made. A file cannot hold a rule of one profile, which would apply in every profile once
/// imported, or one that lasts until an app quits or the user logs out, which a file cannot tie to
/// an app or a login; those are left out, never widened, and listed in `leftOut`, oldest first.
///
/// The built-in rules are in neither: every Tiny Bouncer already has them, and a file cannot say
/// `builtIn`. `builtInCount` says how many were left out, so a client can tell why a list of rules
/// and a file differ.
///
/// On the wire: `{"file": {…}, "leftOut": ["…"], "builtInCount": 12}`. Fields this version does not
/// know are ignored, and `builtInCount`, which a service from before built-in rules does not send,
/// reads as 0; but `file` is read as strictly as any rules file: a file this version cannot read
/// fails the call, never shown in part.
public struct RulesExport: Hashable, Sendable {
  public var file: RulesFile
  /// The rules `file` cannot hold.
  public var leftOut: [UUID]
  /// How many built-in rules were left out of `file`, and are not in `leftOut` either.
  public var builtInCount: Int

  public init(file: RulesFile, leftOut: [UUID] = [], builtInCount: Int = 0) {
    self.file = file
    self.leftOut = leftOut
    self.builtInCount = builtInCount
  }
}

extension RulesExport: Codable {
  private enum CodingKeys: String, CodingKey {
    case file, leftOut, builtInCount
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      file: try container.decode(RulesFile.self, forKey: .file),
      leftOut: try container.decode([UUID].self, forKey: .leftOut),
      builtInCount: try container.decodeIfPresent(Int.self, forKey: .builtInCount) ?? 0)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(file, forKey: .file)
    try container.encode(leftOut, forKey: .leftOut)
    try container.encode(builtInCount, forKey: .builtInCount)
  }
}

/// What the service did with an import, or would do with it in a dry run.
///
/// On the wire: `{"status": "applied", "rules": […], "added": 3, "skipped": 1}`,
/// `{"status": "proposed", "proposal": {…}, …}`, or for a dry run `{"status": "wouldApply" |
/// "wouldPropose", "effect": "tightening" | "widening", …}`. `added` counts the rules the import
/// made, filed or would make, `skipped` the entries it left out because a rule or an earlier
/// entry has them already. An import made or filed names the `auditID` of the one audit entry
/// that records it. Read like a `ChangeOutcome`: a newer `status` or `effect` is kept as unknown,
/// fields this version does not know are ignored, and a known status without the field it names
/// cannot be read.
public struct ImportOutcome: Hashable, Sendable {
  public var status: Open<ChangeStatus>
  public var effect: Open<ChangeEffect>?
  /// The rules made, in the order of their entries in the file, once applied.
  public var rules: [Rule]?
  /// The proposal that holds every rule, once filed.
  public var proposal: Proposal?
  public var added: Int
  public var skipped: Int
  /// The audit entry that records the import; nil for a dry run, which is not recorded.
  public var auditID: UUID?

  public static func applied(_ rules: [Rule], skipped: Int, auditID: UUID? = nil)
    -> ImportOutcome
  {
    ImportOutcome(
      status: .known(.applied), rules: rules, added: rules.count, skipped: skipped,
      auditID: auditID)
  }

  public static func proposed(_ proposal: Proposal, skipped: Int, auditID: UUID? = nil)
    -> ImportOutcome
  {
    ImportOutcome(
      status: .known(.proposed), proposal: proposal, added: proposal.changes.count,
      skipped: skipped, auditID: auditID)
  }

  public static func wouldApply(_ effect: ChangeEffect, added: Int, skipped: Int) -> ImportOutcome {
    ImportOutcome(
      status: .known(.wouldApply), effect: .known(effect), added: added, skipped: skipped)
  }

  public static func wouldPropose(_ effect: ChangeEffect, added: Int, skipped: Int)
    -> ImportOutcome
  {
    ImportOutcome(
      status: .known(.wouldPropose), effect: .known(effect), added: added, skipped: skipped)
  }

  public init(
    status: Open<ChangeStatus>, effect: Open<ChangeEffect>? = nil, rules: [Rule]? = nil,
    proposal: Proposal? = nil, added: Int, skipped: Int, auditID: UUID? = nil
  ) {
    self.status = status
    self.effect = effect
    self.rules = rules
    self.proposal = proposal
    self.added = added
    self.skipped = skipped
    self.auditID = auditID
  }
}

extension ImportOutcome: Codable {
  private enum CodingKeys: String, CodingKey {
    case status, effect, rules, proposal, added, skipped, auditID
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      status: try container.decode(Open<ChangeStatus>.self, forKey: .status),
      effect: try container.decodeUnlessAbsent(Open<ChangeEffect>.self, forKey: .effect),
      rules: try container.decodeUnlessAbsent([Rule].self, forKey: .rules),
      proposal: try container.decodeUnlessAbsent(Proposal.self, forKey: .proposal),
      added: try container.decode(Int.self, forKey: .added),
      skipped: try container.decode(Int.self, forKey: .skipped),
      auditID: try container.decodeUnlessAbsent(UUID.self, forKey: .auditID))
    let named: CodingKeys? =
      switch status {
      case .known(.applied): rules == nil ? .rules : nil
      case .known(.proposed): proposal == nil ? .proposal : nil
      case .known(.wouldApply), .known(.wouldPropose): effect == nil ? .effect : nil
      case .unknown: nil
      }
    if let named {
      throw DecodingError.keyNotFound(
        named, .init(codingPath: decoder.codingPath, debugDescription: "Missing for the status"))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(status, forKey: .status)
    try container.encodeIfPresent(effect, forKey: .effect)
    try container.encodeIfPresent(rules, forKey: .rules)
    try container.encodeIfPresent(proposal, forKey: .proposal)
    try container.encode(added, forKey: .added)
    try container.encode(skipped, forKey: .skipped)
    try container.encodeIfPresent(auditID, forKey: .auditID)
  }
}
