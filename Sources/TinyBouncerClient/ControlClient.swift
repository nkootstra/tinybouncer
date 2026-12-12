import ControlAPI
import Foundation
import TinyBouncerCore

/// The Control API as the CLI, the MCP server and the app call it: one typed method per
/// call, each sending a request envelope through a `ControlTransport` and throwing the service's
/// `ControlError`.
public struct ControlClient: Sendable {
  /// The release every client built from this source reports: the CLI and the MCP server. No
  /// release has been made yet; set at the first one.
  package static let toolVersion = "0.0.0-dev"

  private let transport: any ControlTransport
  /// What this client says about itself in every request it sends, such as the name and version
  /// of the agent harness the MCP server is serving; nil sends nothing. The service records it as
  /// a claim and decides nothing by it. Each of `name` and `version` may hold at most
  /// `ClaimedClient.maximumLength` Unicode scalars, or every call fails with `invalidRequest`.
  public var claimedClient: ClaimedClient?

  public init(transport: any ControlTransport, claimedClient: ClaimedClient? = nil) {
    self.transport = transport
    self.claimedClient = claimedClient
  }

  /// A client of the system extension, the one the shipping executables use. Only the tools the
  /// app embeds reach it, over XPC, for every call, on one connection kept for the process
  /// (`SystemEndpoint`); every call from any other build, a SwiftPM build or a test run
  /// included, fails with `ControlError.unavailable` without sending anything.
  ///
  /// `kind` is what the client asks the extension to serve it as: `.mcp` for an MCP server, the
  /// one `tinybouncer mcp` serves included, so it is an agent whatever its executable may be.
  public static func system(_ kind: CallerKind) -> ControlClient {
    #if os(macOS)
      if let transport = SystemEndpoint.transportForThisProcess(kind) {
        return ControlClient(transport: transport)
      }
    #endif
    return ControlClient(transport: UnavailableTransport())
  }

  public func status() async throws(ControlError) -> FirewallStatus {
    guard case .status(let status) = try await send(.getStatus) else { throw .undecodableAnswer }
    return status
  }

  public func version() async throws(ControlError) -> ServiceVersion {
    guard case .version(let version) = try await send(.getVersion) else { throw .undecodableAnswer }
    return version
  }

  public func capabilities() async throws(ControlError) -> ServiceCapabilities {
    guard case .capabilities(let capabilities) = try await send(.getCapabilities) else {
      throw .undecodableAnswer
    }
    return capabilities
  }

  /// The rules that pass `query`, oldest first.
  public func rules(query: RuleQuery = RuleQuery()) async throws(ControlError) -> [Rule] {
    guard case .rules(let rules) = try await send(.listRules(query)) else {
      throw .undecodableAnswer
    }
    return rules
  }

  /// Throws `ControlError.notFound` when no rule has `id`.
  public func rule(id: UUID) async throws(ControlError) -> Rule {
    guard case .rule(let rule) = try await send(.getRule(id: id)) else { throw .undecodableAnswer }
    return rule
  }

  /// Adds `rule`, or files it as a proposal for a person when it would widen access and this
  /// caller may not do that on its own; the outcome's `status` says which. With `dryRun` nothing
  /// changes and the outcome says what would happen.
  ///
  /// Throws `ControlError.alreadyExists` when a rule with the same definition exists, and
  /// `ControlError.tooManyProposals` when a proposal is needed but too many are waiting.
  public func addRule(_ rule: NewRule, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .addRule(rule, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Removes rule `id` while its revision is still `ifRevision`, or files the removal as a
  /// proposal for a person when it would widen access, as `addRule` does. An `applied` outcome
  /// carries the rule as it was removed.
  ///
  /// Throws `ControlError.notFound` when no rule has `id`, `ControlError.revisionConflict` when the
  /// rule changed since the caller read it, and `ControlError.tooManyProposals` as `addRule` does.
  public func removeRule(id: UUID, ifRevision: Int, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .removeRule(id: id, ifRevision: ifRevision, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Sets what `set` names on rule `id` while its revision is still `ifRevision`, or files the
  /// update as a proposal for a person when it would widen access, as `addRule` does. An
  /// `applied` outcome carries the rule as updated, its revision one higher.
  ///
  /// Throws `ControlError.invalidRequest` when `set` sets nothing or changes nothing,
  /// `ControlError.alreadyExists` when another rule has the definition it would give,
  /// `ControlError.notFound`, `ControlError.revisionConflict` and `ControlError.tooManyProposals`
  /// as `removeRule` does.
  public func updateRule(
    id: UUID, ifRevision: Int, set: RuleUpdate, rationale: String = "", dryRun: Bool = false
  ) async throws(ControlError) -> ChangeOutcome {
    guard
      case .change(let outcome) = try await send(
        .updateRule(
          id: id, ifRevision: ifRevision, set: set, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// The proposals that pass `query`, oldest first.
  public func proposals(query: ProposalQuery = ProposalQuery()) async throws(ControlError)
    -> [Proposal]
  {
    guard case .proposals(let proposals) = try await send(.listProposals(query)) else {
      throw .undecodableAnswer
    }
    return proposals
  }

  /// Throws `ControlError.notFound` when no proposal has `id`.
  public func proposal(id: UUID) async throws(ControlError) -> Proposal {
    guard case .proposal(let proposal) = try await send(.getProposal(id: id)) else {
      throw .undecodableAnswer
    }
    return proposal
  }

  /// Makes every change of the pending proposal `id`, or none, and returns it with the rule each
  /// change acted on. Throws `ControlError.notPending` when it was already approved, rejected or
  /// expired, and the error of a change that cannot be made, such as `alreadyExists`, `notFound`
  /// or `revisionConflict`, leaving it pending.
  public func approveProposal(id: UUID) async throws(ControlError) -> ProposalResolution {
    guard case .resolution(let resolution) = try await send(.approveProposal(id: id)) else {
      throw .undecodableAnswer
    }
    return resolution
  }

  /// Closes the pending proposal `id` without changing anything. Throws `ControlError.notPending`
  /// when it was already approved, rejected or expired.
  public func rejectProposal(id: UUID) async throws(ControlError) -> ProposalResolution {
    guard case .resolution(let resolution) = try await send(.rejectProposal(id: id)) else {
      throw .undecodableAnswer
    }
    return resolution
  }

  /// Sets the mode, or files the change as a proposal for a person when it would let more traffic
  /// through, as `addRule` does: a move toward `silentDeny` (silentDeny < alert < alertOnRisk < silentAllow) is
  /// applied at once. An `applied` outcome carries the mode now.
  ///
  /// Throws `ControlError.invalidRequest` when the firewall is in `mode` already, and
  /// `ControlError.tooManyProposals` as `addRule` does.
  public func setMode(_ mode: OperationMode, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .setMode(mode, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Pauses the filter for `minutes`, from 1 to 1,440, ending a pause that is on sooner or later.
  /// While paused every connection is allowed, so this always counts as widening: a caller below
  /// a person files it as a proposal, as `addRule` does, and the pause then starts when a person
  /// approves it. An `applied` outcome carries the filter state, with the end in whole seconds.
  ///
  /// Throws `ControlError.invalidRequest` for minutes out of range or a filter that is off, and
  /// `ControlError.tooManyProposals` as `addRule` does.
  public func pauseFilter(minutes: Int, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .pauseFilter(minutes: minutes, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Ends a pause now, which can only take traffic away, so it is applied at once for every
  /// caller allowed to write. Throws `ControlError.invalidRequest` when the filter is not paused.
  public func resumeFilter(rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .resumeFilter(rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Turns agent access on or off. Off is applied at once for every caller allowed to write; on
  /// lets AI agents back in, so a caller below a person files it as a proposal, as `addRule`
  /// does. An `applied` outcome carries agent access now.
  ///
  /// Throws `ControlError.invalidRequest` when agent access is `access` already, and
  /// `ControlError.tooManyProposals` as `addRule` does.
  public func setAgentAccess(_ access: AgentAccess, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ChangeOutcome
  {
    guard
      case .change(let outcome) = try await send(
        .setAgentAccess(access, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Turns on or off that agents may allow narrowly on their own (`AgentNarrowAllow`). Off is
  /// applied at once for every caller allowed to write; on gives agents power, so a caller below a
  /// person files it as a proposal. An `applied` outcome carries the setting now.
  ///
  /// Throws `ControlError.invalidRequest` when it is `setting` already, and
  /// `ControlError.tooManyProposals` as `addRule` does.
  public func setAgentNarrowAllow(
    _ setting: AgentNarrowAllow, rationale: String = "", dryRun: Bool = false
  ) async throws(ControlError) -> ChangeOutcome {
    guard
      case .change(let outcome) = try await send(
        .setAgentNarrowAllow(setting, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// The connection alerts the extension holds flows for, oldest first, missed ones included.
  /// Needs `admin`: `ControlError.notPermitted` below it.
  public func alerts() async throws(ControlError) -> [ConnectionAlert] {
    guard case .alerts(let alerts) = try await send(.listAlerts) else {
      throw .undecodableAnswer
    }
    return alerts
  }

  /// Answers alert `id` with `answer`: the service makes the rule it names from the alert's own
  /// facts, publishes it, and the held flows get the verdict. Pass `presenceChecked` only after
  /// checking that a person is there (Touch ID or password), which `answer.needsPresence` says is
  /// needed. Needs `admin`. Throws `ControlError.notFound` for an alert that is gone,
  /// `ControlError.invalidRequest` for an answer that cannot be a rule or needs a presence check
  /// that was not claimed, and `ControlError.storeUnavailable` when the answer could not be kept.
  public func answerAlert(id: UUID, answer: AlertChoice, presenceChecked: Bool = false)
    async throws(ControlError) -> AlertOutcome
  {
    guard
      case .answered(let outcome) = try await send(
        .answerAlert(id: id, answer: answer, presenceChecked: presenceChecked))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// The audit entries that pass `query`, newest first: 100 unless `query.limit` says otherwise;
  /// and what the service says about the part of the log they come from, such as how many entries
  /// in it cannot be read. Throws `ControlError.invalidRequest` for a limit below 1 or above 1,000.
  public func audit(query: AuditQuery = AuditQuery()) async throws(ControlError)
    -> (entries: [AuditEntry], page: AuditPage)
  {
    guard case .audit(let entries, let page) = try await send(.listAudit(query)) else {
      throw .undecodableAnswer
    }
    return (entries, page)
  }

  /// Calls `explainVerdict`: what the firewall would decide for `connection` now, and why.
  public func explainVerdict(_ connection: DescribedConnection) async throws(ControlError)
    -> VerdictExplanation
  {
    guard
      case .explanation(let explanation) = try await send(.explainVerdict(connection: connection))
    else {
      throw .undecodableAnswer
    }
    return explanation
  }

  /// Every rule a rules file can hold, as one, and the ids of those it cannot: rules of one profile,
  /// and rules that last until an app quits or the user logs out. The file is read as strictly as
  /// any rules file, so one this client cannot read fails with `ControlError.undecodableAnswer`.
  /// Throws `ControlError.invalidRequest` when there are more rules than a file holds.
  public func exportRules() async throws(ControlError) -> RulesExport {
    guard case .export(let export) = try await send(.exportRules) else { throw .undecodableAnswer }
    return export
  }

  /// Adds the rules of `file` that are not there yet, all at once, or files them all as one
  /// proposal for a person when one would widen access and this caller may not do that on its
  /// own; the outcome's `status` says which, and how many rules were added and skipped. It never
  /// removes or changes a rule. With `dryRun` nothing changes.
  ///
  /// Throws `ControlError.alreadyExists` when a rule has the definition of an entry with another
  /// lifetime or enabled state, `ControlError.invalidRequest` when nothing in the file is new, two
  /// entries clash, notes are too long or the rules would be too many, and
  /// `ControlError.tooManyProposals` as `addRule` does.
  public func importRules(_ file: RulesFile, rationale: String = "", dryRun: Bool = false)
    async throws(ControlError) -> ImportOutcome
  {
    guard
      case .imported(let outcome) = try await send(
        .importRules(file, rationale: rationale, dryRun: dryRun))
    else { throw .undecodableAnswer }
    return outcome
  }

  /// Each call reads its own answer, so an answer one call cannot read, such as a rule with a
  /// criterion from a later release, fails that call and leaves the others working. The client
  /// cannot trust the service more than the service trusts it: an answer that is not an envelope,
  /// or not the kind the call expects, is `undecodableAnswer`, never a crash.
  private func send(_ request: ControlRequest) async throws(ControlError) -> ControlResponse {
    let bytes: Data
    do {
      bytes = try JSONEncoder().encode(RequestEnvelope(request, client: claimedClient))
    } catch {
      throw .invalidRequest(reason: "The request could not be encoded")
    }
    let reply = try await transport.send(bytes)
    let envelope: ResponseEnvelope
    do {
      envelope = try JSONDecoder().decode(ResponseEnvelope.self, from: reply)
    } catch let error as ControlError {
      throw error
    } catch {
      throw .undecodableAnswer
    }
    return try envelope.result.get()
  }
}

/// Which executable is calling. The role it gets, and the identity recorded for it, are the
/// extension's decision, not the client's.
public enum CallerKind: Hashable, Sendable, CaseIterable {
  /// The `tinybouncer` command-line tool.
  case cli
  /// The `tinybouncer-mcp` server.
  case mcp
}
