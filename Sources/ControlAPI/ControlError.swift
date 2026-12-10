import Foundation
import TinyBouncerCore

/// Why the Control API did not carry out a request.
///
/// On the wire: an object whose `code` field is the case name, next to the case's details, such as
/// `{"code": "notPermitted", "requiredRole": "editor"}`. The codes are stable: clients and agents
/// branch on them. A client reads an error it does not know, or whose details it cannot read, as
/// `unrecognized`, and ignores fields it does not know.
public enum ControlError: Error, Hashable, Sendable {
  /// The caller's role is below the role the call needs.
  case notPermitted(requiredRole: Open<CallerRole>)
  /// The rule or other item the request names does not exist.
  case notFound
  /// A rule with the same definition already exists, as `ruleID`, so there is nothing to add.
  case alreadyExists(ruleID: UUID)
  /// The rule was changed since the caller saw it: its revision is now `current`, not the one the
  /// request named. Read the rule again before deciding.
  case revisionConflict(current: Int)
  /// As many proposals as the service keeps are waiting for a person, so no more can be filed
  /// until one is approved, rejected or expires.
  case tooManyProposals
  /// The proposal is no longer waiting for a person: it was approved, rejected or expired, as
  /// `status` says. A newer service may name a status this version does not know.
  case notPending(status: Open<ProposalStatus>)
  /// The request could not be read or its parameters make no sense.
  case invalidRequest(reason: String)
  /// The system extension that serves the Control API is not running.
  case unavailable
  /// The service is running but cannot save changes, so it made none: reads still answer.
  case storeUnavailable
  /// The caller made as many writes as it may in a while, so the service refused this one and
  /// changed nothing. It may write again at `retryAt`, `retryAfter` seconds after the refusal;
  /// both are whole seconds, rounded up. Only callers below `editor` are limited.
  case rateLimited(retryAt: Date, retryAfter: Int)
  /// A person turned agent access off, so the service answers no call from the MCP server, reads
  /// included, until a person turns it on again. See `AgentAccess`.
  case agentAccessOff
  /// The request was written for an API version this service does not speak; `supported` lists
  /// the versions it does.
  case unsupportedVersion(requested: Int, supported: [Int])
  /// The request names a call this service does not know, such as one added in a later release.
  /// `call` is the name as sent, cut to 64 Unicode scalars.
  case unsupportedCall(call: String)
  /// The service answered with an error code this client does not know, or with details it cannot
  /// read. Made by a client, never sent by the service.
  case unrecognized(code: String)
  /// The service's answer could not be read: it is not a response envelope, is not the kind of
  /// answer the call expects, or holds a value this client cannot read, such as a rule with a
  /// criterion added in a later release. Made by a client, never sent by the service.
  case undecodableAnswer
}

extension ControlError: Codable {
  /// The codes a service sends. Visible to the package so the schema module builds one branch per
  /// code.
  package enum Code: String, Codable, CaseIterable {
    case notPermitted, notFound, alreadyExists, revisionConflict, tooManyProposals, notPending
    case invalidRequest
    case unavailable, storeUnavailable, unsupportedVersion, unsupportedCall
    case rateLimited, agentAccessOff
  }

  private enum CodingKeys: String, CodingKey {
    case code, requiredRole, ruleID, current, status, reason, requested, supported, call
    case retryAt, retryAfter
  }

  // So `--json` can report a client's own failure in the same form; a service that sent it would
  // be read as unrecognized.
  private static let undecodableAnswerCode = "undecodableAnswer"

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let name = try container.decode(String.self, forKey: .code)
    guard let code = Code(rawValue: name), let error = try? Self(code, from: container) else {
      self = .unrecognized(code: name)
      return
    }
    self = error
  }

  private init(_ code: Code, from container: KeyedDecodingContainer<CodingKeys>) throws {
    switch code {
    case .notPermitted:
      self = .notPermitted(
        requiredRole: try container.decode(Open<CallerRole>.self, forKey: .requiredRole))
    case .notFound:
      self = .notFound
    case .alreadyExists:
      self = .alreadyExists(ruleID: try container.decode(UUID.self, forKey: .ruleID))
    case .revisionConflict:
      self = .revisionConflict(current: try container.decode(Int.self, forKey: .current))
    case .tooManyProposals:
      self = .tooManyProposals
    case .notPending:
      self = .notPending(status: try container.decode(Open<ProposalStatus>.self, forKey: .status))
    case .invalidRequest:
      self = .invalidRequest(reason: try container.decode(String.self, forKey: .reason))
    case .unavailable:
      self = .unavailable
    case .storeUnavailable:
      self = .storeUnavailable
    case .unsupportedVersion:
      self = .unsupportedVersion(
        requested: try container.decode(Int.self, forKey: .requested),
        supported: try container.decode([Int].self, forKey: .supported))
    case .unsupportedCall:
      self = .unsupportedCall(call: try container.decode(String.self, forKey: .call))
    case .rateLimited:
      self = .rateLimited(
        retryAt: try container.decode(WholeSecondDate.self, forKey: .retryAt).date,
        retryAfter: try container.decode(Int.self, forKey: .retryAfter))
    case .agentAccessOff:
      self = .agentAccessOff
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .notPermitted(let role):
      try container.encode(Code.notPermitted, forKey: .code)
      try container.encode(role, forKey: .requiredRole)
    case .notFound:
      try container.encode(Code.notFound, forKey: .code)
    case .alreadyExists(let ruleID):
      try container.encode(Code.alreadyExists, forKey: .code)
      try container.encode(ruleID, forKey: .ruleID)
    case .revisionConflict(let current):
      try container.encode(Code.revisionConflict, forKey: .code)
      try container.encode(current, forKey: .current)
    case .tooManyProposals:
      try container.encode(Code.tooManyProposals, forKey: .code)
    case .notPending(let status):
      try container.encode(Code.notPending, forKey: .code)
      try container.encode(status, forKey: .status)
    case .invalidRequest(let reason):
      try container.encode(Code.invalidRequest, forKey: .code)
      try container.encode(reason, forKey: .reason)
    case .unavailable:
      try container.encode(Code.unavailable, forKey: .code)
    case .storeUnavailable:
      try container.encode(Code.storeUnavailable, forKey: .code)
    case .unsupportedVersion(let requested, let supported):
      try container.encode(Code.unsupportedVersion, forKey: .code)
      try container.encode(requested, forKey: .requested)
      try container.encode(supported, forKey: .supported)
    case .unsupportedCall(let call):
      try container.encode(Code.unsupportedCall, forKey: .code)
      try container.encode(call, forKey: .call)
    case .rateLimited(let retryAt, let retryAfter):
      try container.encode(Code.rateLimited, forKey: .code)
      try container.encode(WholeSecondDate(retryAt), forKey: .retryAt)
      try container.encode(retryAfter, forKey: .retryAfter)
    case .agentAccessOff:
      try container.encode(Code.agentAccessOff, forKey: .code)
    case .unrecognized(let code):
      try container.encode(code, forKey: .code)
    case .undecodableAnswer:
      try container.encode(Self.undecodableAnswerCode, forKey: .code)
    }
  }
}
