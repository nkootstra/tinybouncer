import Foundation
import TinyBouncerCore

/// A connection described by a caller, for `explainVerdict` to decide as the firewall would: no
/// such connection needs to exist.
///
/// On the wire: `{"codeID": …, "path": …, "hostname": …, "address": …, "port": 443, "protocol":
/// "tcp", "direction": "outgoing", "owner": "me"}`. Every key may be left out; `protocol`,
/// `direction` and `owner` default to `tcp`, `outgoing` and `me`. Decoding refuses unknown keys and
/// `null`. What the service checks once the caller's role allows the call is in `problem`.
///
/// A rule matches a process by code ID or by path, so a connection described by one of them is
/// not covered by a rule about the other.
public struct DescribedConnection: Hashable, Sendable {
  /// The most Unicode scalars `hostname` may hold: a DNS name's 253 and a trailing dot.
  public static let maximumHostnameLength = 254
  /// The most Unicode scalars `codeID` and `path` may each hold.
  public static let maximumProcessLength = 1024

  /// The code-signing identity of the app, such as `EXAMPLE123/com.example.app`.
  public var codeID: String?
  /// The app's executable path.
  public var path: String?
  /// The hostname the app asks for.
  public var hostname: String?
  /// The address of the far end.
  public var address: InternetAddress?
  /// The service port; required for `tcp` and `udp`, refused for `icmp`.
  public var port: UInt16?
  public var `protocol`: NetworkProtocol
  public var direction: Direction
  public var owner: ProcessOwner

  public init(
    codeID: String? = nil, path: String? = nil, hostname: String? = nil,
    address: InternetAddress? = nil, port: UInt16?, protocol: NetworkProtocol = .tcp,
    direction: Direction = .outgoing, owner: ProcessOwner = .me
  ) {
    self.codeID = codeID
    self.path = path
    self.hostname = hostname
    self.address = address
    self.port = port
    self.protocol = `protocol`
    self.direction = direction
    self.owner = owner
  }

  /// The connection as `PolicySnapshot` decides it, with no helper process acting for the app.
  public var attempt: ConnectionAttempt {
    ConnectionAttempt(
      process: ProcessIdentity(codeID: codeID, path: path), owner: owner,
      remoteHostname: hostname, remoteAddress: address, port: port, protocol: `protocol`,
      direction: direction)
  }

  /// Why the service refuses this description as `invalidRequest`, or nil when it accepts it:
  /// neither a hostname nor an address, a port missing for `tcp` or `udp` or given for `icmp`, or
  /// text over its cap.
  package var problem: String? {
    if hostname == nil && address == nil {
      return "Name the far end: a hostname, an address or both"
    }
    switch (`protocol`, port) {
    case (.tcp, nil), (.udp, nil): return "port is required for tcp and udp"
    case (.icmp, .some): return "icmp has no port; leave port out"
    default: break
    }
    let capped: [(String, String?, Int)] = [
      ("hostname", hostname, Self.maximumHostnameLength),
      ("codeID", codeID, Self.maximumProcessLength),
      ("path", path, Self.maximumProcessLength),
    ]
    for (field, text, maximum) in capped
    where (text?.unicodeScalars.count ?? 0) > maximum {
      return "\(field) may hold at most \(maximum) characters"
    }
    return nil
  }
}

extension DescribedConnection: Codable {
  package enum CodingKeys: String, CodingKey, CaseIterable {
    case codeID, path, hostname, address, port, `protocol`, direction, owner
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      codeID: try container.decodeUnlessAbsent(String.self, forKey: .codeID),
      path: try container.decodeUnlessAbsent(String.self, forKey: .path),
      hostname: try container.decodeUnlessAbsent(String.self, forKey: .hostname),
      address: try container.decodeUnlessAbsent(InternetAddress.self, forKey: .address),
      port: try container.decodeUnlessAbsent(UInt16.self, forKey: .port),
      protocol: try container.decodeUnlessAbsent(NetworkProtocol.self, forKey: .protocol) ?? .tcp,
      direction: try container.decodeUnlessAbsent(Direction.self, forKey: .direction)
        ?? .outgoing,
      owner: try container.decodeUnlessAbsent(ProcessOwner.self, forKey: .owner) ?? .me)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(codeID, forKey: .codeID)
    try container.encodeIfPresent(path, forKey: .path)
    try container.encodeIfPresent(hostname, forKey: .hostname)
    try container.encodeIfPresent(address, forKey: .address)
    try container.encodeIfPresent(port, forKey: .port)
    try container.encode(`protocol`, forKey: .protocol)
    try container.encode(direction, forKey: .direction)
    try container.encode(owner, forKey: .owner)
  }
}

/// What decided a verdict. A newer service may add values.
public enum VerdictSource: String, Hashable, Sendable, Codable, CaseIterable {
  /// A rule covers the connection: its action is the verdict, except that an `ask` rule in a
  /// silent mode gets the mode's verdict.
  case rule
  /// No rule in force covers the connection, so the mode decides.
  case mode
  /// The filter is off or paused, so every connection is allowed.
  case filter
}

/// A rule named in an explanation, by its id and revision, with its action and, in the lists of
/// rules that did not decide, why.
public struct ExplainedRule: Hashable, Sendable {
  public var id: UUID
  public var revision: Int
  public var action: RuleAction
  /// For an outranked rule: the first precedence step on which the winning rule beats it.
  public var lostOn: Open<PrecedenceStep>?
  /// For a rule not in force: why it takes no part.
  public var inactiveBecause: Open<PolicySnapshot.InactiveReason>?

  public init(
    id: UUID, revision: Int, action: RuleAction,
    lostOn: Open<PrecedenceStep>? = nil,
    inactiveBecause: Open<PolicySnapshot.InactiveReason>? = nil
  ) {
    self.id = id
    self.revision = revision
    self.action = action
    self.lostOn = lostOn
    self.inactiveBecause = inactiveBecause
  }
}

extension ExplainedRule: Codable {
  private enum CodingKeys: String, CodingKey {
    case id, revision, action, lostOn, inactiveBecause
  }

  /// Ignores keys it does not know; refuses `null` where the service leaves a key out.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      id: try container.decode(UUID.self, forKey: .id),
      revision: try container.decode(Int.self, forKey: .revision),
      action: try container.decode(RuleAction.self, forKey: .action),
      lostOn: try container.decodeUnlessAbsent(Open<PrecedenceStep>.self, forKey: .lostOn),
      inactiveBecause: try container.decodeUnlessAbsent(
        Open<PolicySnapshot.InactiveReason>.self, forKey: .inactiveBecause))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(revision, forKey: .revision)
    try container.encode(action, forKey: .action)
    try container.encodeIfPresent(lostOn, forKey: .lostOn)
    try container.encodeIfPresent(inactiveBecause, forKey: .inactiveBecause)
  }
}

/// The answer to `explainVerdict`: the verdict the firewall would give the connection now, what
/// decided it, and the rules that cover the connection without deciding it.
///
/// It comes from the same evaluation that decides real connections, over the policy in force:
/// a degraded service answers from its empty policy in `alert` mode and names its `storeIssue`, as
/// `getStatus` does. `outranked` lists the other rules in force that cover the connection, best
/// first, each with the step it lost on; `inactive` lists the rules that would cover it but are
/// disabled, in another profile or expired, best first. While the filter is off or paused no rule
/// is consulted and both are empty.
///
/// On the wire: `{"verdict": "deny", "decidedBy": "rule", "rule": {…}, "mode": "alert",
/// "filter": "running", "outranked": […], "inactive": […]}`. A newer `verdict`, `decidedBy`,
/// `lostOn` or `inactiveBecause` is kept as unknown, and fields this version does not know are
/// ignored; `decidedBy` `rule` without `rule` cannot be read.
public struct VerdictExplanation: Hashable, Sendable {
  public var verdict: Open<Evaluation.Verdict>
  public var decidedBy: Open<VerdictSource>
  /// The rule that decided, when one did.
  public var rule: ExplainedRule?
  /// The mode in force: the verdict when no rule decided, and the verdict of an `ask` rule in a
  /// silent mode.
  public var mode: Open<OperationMode>
  /// The filter state in force.
  public var filter: Open<FilterState>
  public var outranked: [ExplainedRule]
  public var inactive: [ExplainedRule]
  /// Why the service runs degraded, as `FirewallStatus.storeIssue`; nil when it does not.
  public var storeIssue: Open<StoreIssue>?

  public init(
    verdict: Open<Evaluation.Verdict>, decidedBy: Open<VerdictSource>, rule: ExplainedRule? = nil,
    mode: Open<OperationMode>, filter: Open<FilterState>, outranked: [ExplainedRule] = [],
    inactive: [ExplainedRule] = [], storeIssue: Open<StoreIssue>? = nil
  ) {
    self.verdict = verdict
    self.decidedBy = decidedBy
    self.rule = rule
    self.mode = mode
    self.filter = filter
    self.outranked = outranked
    self.inactive = inactive
    self.storeIssue = storeIssue
  }

  /// The wire form of `explanation`, made at `now` from a snapshot of `rules` in `mode` and
  /// `filter`. `rules` supplies the revisions, which a snapshot does not keep.
  package init(
    _ explanation: PolicySnapshot.Explanation, rules: [Rule], mode: OperationMode,
    filter: FilterState, storeIssue: StoreIssue?
  ) {
    let revisions = Dictionary(rules.map { ($0.id, $0.revision) }) { first, _ in first }
    func named(_ entry: PolicySnapshot.Entry) -> ExplainedRule {
      ExplainedRule(
        id: entry.ruleID, revision: revisions[entry.ruleID] ?? 0,
        action: entry.definition.action)
    }
    let source: VerdictSource
    var rule: ExplainedRule?
    switch explanation.evaluation.reason {
    case .filterOff, .filterPaused: source = .filter
    case .noRule: source = .mode
    case .rule(let decision):
      source = .rule
      rule = decision.winner.map(named)
    }
    self.init(
      verdict: .known(explanation.evaluation.verdict), decidedBy: .known(source), rule: rule,
      mode: .known(mode), filter: .known(filter),
      outranked: explanation.outranked.map {
        var named = named($0.entry)
        named.lostOn = .known($0.lostOn)
        return named
      },
      inactive: explanation.inactive.map {
        var named = named($0.entry)
        named.inactiveBecause = .known($0.reason)
        return named
      },
      storeIssue: storeIssue.map(Open.known))
  }
}

extension VerdictExplanation: Codable {
  private enum CodingKeys: String, CodingKey {
    case verdict, decidedBy, rule, mode, filter, outranked, inactive, storeIssue
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      verdict: try container.decode(Open<Evaluation.Verdict>.self, forKey: .verdict),
      decidedBy: try container.decode(Open<VerdictSource>.self, forKey: .decidedBy),
      rule: try container.decodeUnlessAbsent(ExplainedRule.self, forKey: .rule),
      mode: try container.decode(Open<OperationMode>.self, forKey: .mode),
      filter: try container.decode(Open<FilterState>.self, forKey: .filter),
      outranked: try container.decode([ExplainedRule].self, forKey: .outranked),
      inactive: try container.decode([ExplainedRule].self, forKey: .inactive),
      storeIssue: try container.decodeUnlessAbsent(Open<StoreIssue>.self, forKey: .storeIssue))
    if decidedBy == .known(.rule), rule == nil {
      throw DecodingError.keyNotFound(
        CodingKeys.rule,
        .init(codingPath: decoder.codingPath, debugDescription: "Missing for decidedBy rule"))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(verdict, forKey: .verdict)
    try container.encode(decidedBy, forKey: .decidedBy)
    try container.encodeIfPresent(rule, forKey: .rule)
    try container.encode(mode, forKey: .mode)
    try container.encode(filter, forKey: .filter)
    try container.encode(outranked, forKey: .outranked)
    try container.encode(inactive, forKey: .inactive)
    try container.encodeIfPresent(storeIssue, forKey: .storeIssue)
  }
}

extension Evaluation.Verdict: ExtensibleValue {}
extension VerdictSource: ExtensibleValue {}
extension PrecedenceStep: ExtensibleValue {}
extension PolicySnapshot.InactiveReason: ExtensibleValue {}
