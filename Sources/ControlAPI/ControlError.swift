import Foundation
import TinyBouncerCore

/// Why the Control API did not carry out a request.
///
/// On the wire: an object whose `code` field is the case name, next to the case's details, such as
/// `{"code": "notPermitted", "requiredRole": "editor"}`. The codes are stable: clients and agents
/// branch on them.
public enum ControlError: Error, Hashable, Sendable {
  /// The caller's role is below the role the call needs.
  case notPermitted(requiredRole: CallerRole)
  /// The change would widen access, so it was filed as a proposal for a person to approve.
  case needsApproval(proposalID: UUID)
  /// The rule or other item the request names does not exist.
  case notFound
  /// The request could not be read or its parameters make no sense.
  case invalidRequest(reason: String)
  /// The system extension that serves the Control API is not running.
  case unavailable
  /// The request was written for an API version this service does not speak; the response
  /// envelope carries the version it does speak.
  case unsupportedVersion(requested: Int)
}

extension ControlError: Codable {
  // Visible to the package so the schema module builds one branch per code.
  package enum Code: String, Codable, CaseIterable {
    case notPermitted, needsApproval, notFound, invalidRequest, unavailable, unsupportedVersion
  }

  private enum CodingKeys: String, CodingKey {
    case code, requiredRole, proposalID, reason, requested
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    switch try container.decode(Code.self, forKey: .code) {
    case .notPermitted:
      try decoder.refuseKeys(except: [CodingKeys.code, .requiredRole])
      self = .notPermitted(
        requiredRole: try container.decode(CallerRole.self, forKey: .requiredRole))
    case .needsApproval:
      try decoder.refuseKeys(except: [CodingKeys.code, .proposalID])
      self = .needsApproval(proposalID: try container.decode(UUID.self, forKey: .proposalID))
    case .notFound:
      try decoder.refuseKeys(except: [CodingKeys.code])
      self = .notFound
    case .invalidRequest:
      try decoder.refuseKeys(except: [CodingKeys.code, .reason])
      self = .invalidRequest(reason: try container.decode(String.self, forKey: .reason))
    case .unavailable:
      try decoder.refuseKeys(except: [CodingKeys.code])
      self = .unavailable
    case .unsupportedVersion:
      try decoder.refuseKeys(except: [CodingKeys.code, .requested])
      self = .unsupportedVersion(requested: try container.decode(Int.self, forKey: .requested))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .notPermitted(let role):
      try container.encode(Code.notPermitted, forKey: .code)
      try container.encode(role, forKey: .requiredRole)
    case .needsApproval(let proposalID):
      try container.encode(Code.needsApproval, forKey: .code)
      try container.encode(proposalID, forKey: .proposalID)
    case .notFound:
      try container.encode(Code.notFound, forKey: .code)
    case .invalidRequest(let reason):
      try container.encode(Code.invalidRequest, forKey: .code)
      try container.encode(reason, forKey: .reason)
    case .unavailable:
      try container.encode(Code.unavailable, forKey: .code)
    case .unsupportedVersion(let requested):
      try container.encode(Code.unsupportedVersion, forKey: .code)
      try container.encode(requested, forKey: .requested)
    }
  }
}
