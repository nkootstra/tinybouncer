import Foundation
import TinyBouncerCore

/// The name of a Control API call, as it appears in a request's `call` field and in
/// `Capabilities`.
public enum Call: String, Hashable, Sendable, Codable, CaseIterable {
  case getStatus
  case getVersion
  case getCapabilities
  case listRules
  case getRule

  /// The least powerful role allowed to make this call.
  public var minimumRole: Role {
    switch self {
    case .getStatus, .getVersion, .getCapabilities, .listRules, .getRule: .reader
    }
  }
}

/// A call to the Control API with its parameters.
///
/// On the wire: an object whose `call` field names the call, next to that call's parameters, such
/// as `{"call": "getRule", "id": "…"}`. Decoding refuses fields the call does not define, so a
/// request cannot carry a role or anything else the service would have to ignore.
public enum Request: Hashable, Sendable {
  case getStatus
  case getVersion
  case getCapabilities
  /// The rules that pass `filter`, oldest first; rules created in the same second are ordered by
  /// id, so the same rules always list in the same order.
  case listRules(RuleFilter)
  case getRule(id: UUID)

  public var call: Call {
    switch self {
    case .getStatus: .getStatus
    case .getVersion: .getVersion
    case .getCapabilities: .getCapabilities
    case .listRules: .listRules
    case .getRule: .getRule
    }
  }

  public var minimumRole: Role { call.minimumRole }

  /// Whether a caller with `role` may make this request: the only role check a call needs.
  public func isPermitted(role: Role) -> Bool {
    role >= minimumRole
  }
}

extension Request: Codable {
  private enum CodingKeys: String, CodingKey {
    case call, filter, id
  }

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let call = try container.decode(Call.self, forKey: .call)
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
      try decoder.refuseKeys(except: [CodingKeys.call, .filter])
      self = .listRules(try container.decodeIfPresent(RuleFilter.self, forKey: .filter) ?? .init())
    case .getRule:
      try decoder.refuseKeys(except: [CodingKeys.call, .id])
      self = .getRule(id: try container.decode(UUID.self, forKey: .id))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(call, forKey: .call)
    switch self {
    case .getStatus, .getVersion, .getCapabilities:
      break
    case .listRules(let filter):
      try container.encode(filter, forKey: .filter)
    case .getRule(let id):
      try container.encode(id, forKey: .id)
    }
  }
}

/// Narrows `listRules` to the rules whose fields equal every criterion that is set. An empty
/// filter passes every rule.
public struct RuleFilter: Hashable, Sendable {
  public var action: RuleAction?
  public var origin: RuleOrigin?
  public var enabled: Bool?
  public var approved: Bool?

  public init(
    action: RuleAction? = nil,
    origin: RuleOrigin? = nil,
    enabled: Bool? = nil,
    approved: Bool? = nil
  ) {
    self.action = action
    self.origin = origin
    self.enabled = enabled
    self.approved = approved
  }
}

extension RuleFilter: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case action, origin, enabled, approved
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      action: try container.decodeIfPresent(RuleAction.self, forKey: .action),
      origin: try container.decodeIfPresent(RuleOrigin.self, forKey: .origin),
      enabled: try container.decodeIfPresent(Bool.self, forKey: .enabled),
      approved: try container.decodeIfPresent(Bool.self, forKey: .approved))
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encodeIfPresent(action, forKey: .action)
    try container.encodeIfPresent(origin, forKey: .origin)
    try container.encodeIfPresent(enabled, forKey: .enabled)
    try container.encodeIfPresent(approved, forKey: .approved)
  }
}
