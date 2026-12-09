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

  /// The least powerful role allowed to make this call.
  public var minimumRole: CallerRole {
    switch self {
    case .getStatus, .getVersion, .getCapabilities, .listRules, .getRule: .reader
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

  public var call: ControlCall {
    switch self {
    case .getStatus: .getStatus
    case .getVersion: .getVersion
    case .getCapabilities: .getCapabilities
    case .listRules: .listRules
    case .getRule: .getRule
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
    case call, query, id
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
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(call, forKey: .call)
    switch self {
    case .getStatus, .getVersion, .getCapabilities:
      break
    case .listRules(let query):
      try container.encode(query, forKey: .query)
    case .getRule(let id):
      try container.encode(id, forKey: .id)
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
