import ControlAPI
import Foundation
import TinyBouncerCore

/// The service behind the Control API: reads a request envelope and writes the response envelope.
///
/// The host that receives the bytes, such as the system extension's XPC listener or the in-process
/// fake, decides who the caller is and passes it in as a `Caller`; a request has no say in it.
public actor PolicyService {
  /// The largest request envelope, in bytes, the service reads. Every request today is far
  /// smaller; the cap keeps a hostile caller from making the service parse megabytes.
  public static let maximumRequestSize = 64 * 1024

  /// The session the service records what it does on its own in, such as expiring a proposal:
  /// one per service, so its own entries group together as one connection's do.
  public nonisolated let serviceSession: UUID
  private var state: PolicyState
  private let now: @Sendable () -> Date
  private let newID: @Sendable () -> UUID

  /// - Parameters:
  ///   - now: The clock the service dates what it makes by. Tests pass a fixed one.
  ///   - newID: Where the ids of what the service makes come from. Tests pass a counter.
  ///   - serviceSession: The `session` of the service's own audit entries.
  public init(
    state: PolicyState,
    now: @escaping @Sendable () -> Date = { Date() },
    newID: @escaping @Sendable () -> UUID = { UUID() },
    serviceSession: UUID = UUID()
  ) {
    self.state = state
    self.now = now
    self.newID = newID
    self.serviceSession = serviceSession
  }

  /// Answers one encoded `RequestEnvelope` from `caller` with an encoded `ResponseEnvelope`.
  ///
  /// What the envelope's `client` claims is recorded in the audit log beside `caller` and used for
  /// nothing else: not the role, the gate or any cap. Never throws: oversized or unreadable input becomes `invalidRequest`, another API version
  /// becomes `unsupportedVersion`, a call this version does not know becomes `unsupportedCall`,
  /// and a request above the caller's role becomes `notPermitted` before the service looks at its
  /// parameters.
  public func handle(_ bytes: Data, caller: Caller) -> Data {
    encode(ResponseEnvelope(answer(bytes, caller: caller)))
  }

  private func answer(_ bytes: Data, caller: Caller) -> Result<ControlResponse, ControlError> {
    guard bytes.count <= Self.maximumRequestSize else {
      return .failure(
        .invalidRequest(reason: "The request is larger than \(Self.maximumRequestSize) bytes"))
    }
    let envelope: RequestEnvelope
    do {
      envelope = try JSONDecoder().decode(RequestEnvelope.self, from: bytes)
    } catch let error as ControlError {
      return .failure(error)
    } catch {
      // A fixed reason: decoder messages differ by platform and can echo the caller's input.
      return .failure(
        .invalidRequest(reason: "The request is not a valid Control API request envelope"))
    }
    let request = envelope.request
    guard request.isPermitted(role: caller.role) else {
      return .failure(.notPermitted(requiredRole: .known(request.minimumRole)))
    }
    // One reading of the clock per request, so everything it makes or expires agrees on the time.
    let now = now()
    state.expireProposals(at: now, serviceSession: serviceSession, newID: newID)
    return answer(request, from: caller, claiming: envelope.client, at: now)
  }

  // No default case: a new call does not compile until it is answered here, which is what keeps
  // `getCapabilities` truthful.
  private func answer(
    _ request: ControlRequest, from caller: Caller, claiming client: ClaimedClient?, at now: Date
  ) -> Result<ControlResponse, ControlError> {
    switch request {
    case .getStatus:
      .success(
        .status(
          FirewallStatus(
            filter: state.filter, mode: state.mode, activeProfile: state.activeProfile,
            extensionHealth: state.extensionHealth, productVersion: state.productVersion)))
    case .getVersion:
      .success(.version(ServiceVersion(productVersion: state.productVersion)))
    case .getCapabilities:
      .success(.capabilities(ServiceCapabilities(calls: Set(ControlCall.allCases))))
    case .listRules(let query):
      .success(.rules(state.rules.filter(query.passes).sorted(by: Self.listOrder)))
    case .getRule(let id):
      state.rules.first { $0.id == id }.map { .success(.rule($0)) } ?? .failure(.notFound)
    case .addRule(let rule, let rationale, let dryRun):
      write(
        .addRule(rule), notes: rule.notes, rationale: rationale, dryRun: dryRun, from: caller,
        claiming: client, at: now
      ).map(ControlResponse.change)
    case .removeRule(let id, let ifRevision, let rationale, let dryRun):
      write(
        .removeRule(id: id, ifRevision: ifRevision), notes: nil, rationale: rationale,
        dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .updateRule(let id, let ifRevision, let set, let rationale, let dryRun):
      write(
        .updateRule(id: id, ifRevision: ifRevision, set: set), notes: set.notes,
        rationale: rationale, dryRun: dryRun, from: caller, claiming: client, at: now
      ).map(ControlResponse.change)
    case .listProposals(let query):
      .success(
        .proposals(
          state.proposals.filter(query.passes).sorted(by: Self.listOrder).map(\.proposal)))
    case .getProposal(let id):
      state.proposals.first { $0.id == id }.map { .success(.proposal($0.proposal)) }
        ?? .failure(.notFound)
    case .approveProposal(let id):
      resolveProposal(id, approve: true, by: caller, claiming: client, at: now).map(
        ControlResponse.resolution)
    case .rejectProposal(let id):
      resolveProposal(id, approve: false, by: caller, claiming: client, at: now).map(
        ControlResponse.resolution)
    case .listAudit(let query):
      listAudit(query)
    }
  }

  /// Approves or rejects a pending proposal. Approval runs every change through the gate again on
  /// the approver's authority, with the provenance of the caller that asked, and makes all of them
  /// or none: one that cannot be made, such as a rule that exists by now, fails the approval with
  /// its error and leaves the proposal pending, for a person to reject. So does a change to a rule
  /// that was removed or changed since it was proposed: `notFound` or `revisionConflict`.
  private func resolveProposal(
    _ id: UUID, approve: Bool, by caller: Caller, claiming client: ClaimedClient?, at now: Date
  ) -> Result<ProposalResolution, ControlError> {
    guard let record = state.proposals.first(where: { $0.id == id }) else {
      return .failure(.notFound)
    }
    guard record.status == .pending else {
      return .failure(.notPending(status: .known(record.status)))
    }
    do {
      guard approve else {
        return .success(
          try state.reject(id, by: caller, claiming: client, at: now, newID: newID))
      }
      var authorized: [AuthorizedChange] = []
      for change in record.changes {
        switch authorize(change, authority: caller.role, requester: record.requester, on: state) {
        case .apply(let change): authorized.append(change)
        // Unreachable while approving needs editor, who may make every change; refused, not made.
        case .propose: return .failure(.notPermitted(requiredRole: .known(.editor)))
        case .refuse(let role): return .failure(.notPermitted(requiredRole: .known(role)))
        }
      }
      return .success(
        try state.approve(
          id, authorized: authorized, by: caller, claiming: client, at: now, newID: newID))
    } catch {
      return .failure(error)
    }
  }

  /// Makes the change or files it as a proposal, as the gate decides; a dry run stops short of
  /// either. Checks run in the same order with or without `dryRun`, so a dry run fails exactly
  /// when the real call would: the caps on the caller's text, then what makes the change
  /// impossible (`PolicyState.check`), then the gate, then the cap on pending proposals.
  private func write(
    _ change: PolicyChange, notes: String?, rationale: String, dryRun: Bool, from caller: Caller,
    claiming client: ClaimedClient?, at now: Date
  ) -> Result<ChangeOutcome, ControlError> {
    if let refusal = notes.flatMap({
      Self.refusal(ofLength: $0, "notes", atMost: NewRule.maximumNotesLength)
    })
      ?? Self.refusal(ofLength: rationale, "rationale", atMost: Proposal.maximumRationaleLength)
    {
      return .failure(refusal)
    }
    do {
      try state.check(change)
    } catch {
      return .failure(error)
    }
    switch authorize(change, authority: caller.role, requester: caller, on: state) {
    case .refuse(let role):
      // Unreachable while every write needs agent and the gate refuses only below it; recorded,
      // as every refusal of the gate is, should that change.
      if !dryRun {
        state.recordRefusal(of: change, by: caller, claiming: client, at: now, newID: newID)
      }
      return .failure(.notPermitted(requiredRole: .known(role)))
    case .apply(let authorized):
      if dryRun { return .success(.wouldApply(effect(of: change, on: state))) }
      do {
        // One change acts on exactly one rule; answering beats crashing if that ever changes.
        let applied = try state.apply(
          [authorized], by: caller, claiming: client, at: now, newID: newID)
        guard let rule = applied.rules.first, let auditID = applied.auditIDs.first else {
          return .failure(.unavailable)
        }
        return .success(.applied(rule, auditID: auditID))
      } catch {
        return .failure(error)
      }
    case .propose:
      guard state.proposals.count(where: { $0.status == .pending }) < Proposal.maximumPending
      else {
        return .failure(.tooManyProposals)
      }
      if dryRun { return .success(.wouldPropose(effect(of: change, on: state))) }
      let filed = state.file(
        change, rationale: rationale, by: caller, claiming: client, at: now, newID: newID)
      return .success(.proposed(filed.proposal.proposal, auditID: filed.auditID))
    }
  }

  /// Newest first: the reverse of the order entries were recorded in, which a clock set back cannot
  /// disturb.
  private func listAudit(_ query: AuditQuery) -> Result<ControlResponse, ControlError> {
    let limit = query.limit ?? AuditQuery.defaultLimit
    guard (1...AuditQuery.maximumLimit).contains(limit) else {
      return .failure(
        .invalidRequest(reason: "limit must be from 1 to \(AuditQuery.maximumLimit)"))
    }
    return .success(
      .audit(
        Array(
          state.audit.reversed().lazy.filter { entry in
            (query.since.map { entry.at >= $0 } ?? true)
              && (query.actor.map { entry.actor.identity.name == $0 } ?? true)
              && (query.session.map { entry.actor.identity.session == $0 } ?? true)
          }.prefix(limit))))
  }

  /// `invalidRequest` when `text` holds more than `maximum` Unicode scalars, the unit JSON Schema's
  /// `maxLength` counts.
  private static func refusal(ofLength text: String, _ field: String, atMost maximum: Int)
    -> ControlError?
  {
    guard text.unicodeScalars.count > maximum else { return nil }
    return .invalidRequest(reason: "\(field) may hold at most \(maximum) characters")
  }

  /// `listRules` and `listProposals` answer oldest first; items created in the same second go by
  /// id, so the same items always come back in the same order.
  private static func listOrder<Item: Identifiable<UUID>>(_ lhs: Item, _ rhs: Item) -> Bool
  where Item: Dated {
    if lhs.createdAt != rhs.createdAt { return lhs.createdAt < rhs.createdAt }
    return lhs.id.uuidString < rhs.id.uuidString
  }

  private func encode(_ envelope: ResponseEnvelope) -> Data {
    do {
      return try JSONEncoder().encode(envelope)
    } catch {
      // Unreachable with today's types; answering beats crashing the process that filters traffic.
      return Data(#"{"apiVersion":\#(ControlAPI.apiVersion),"error":{"code":"unavailable"}}"#.utf8)
    }
  }
}

extension RuleQuery {
  fileprivate func passes(_ rule: Rule) -> Bool {
    (action.map { $0 == rule.definition.action } ?? true)
      && (origin.map { $0 == rule.origin } ?? true)
      && (enabled.map { $0 == rule.enabled } ?? true)
  }
}

/// What `listOrder` sorts by besides the id.
private protocol Dated {
  var createdAt: Date { get }
}

extension Rule: Dated {}
extension ProposalRecord: Dated {}

extension ProposalQuery {
  fileprivate func passes(_ proposal: ProposalRecord) -> Bool {
    status.map { $0 == proposal.status } ?? true
  }
}
