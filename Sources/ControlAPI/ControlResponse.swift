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
}

extension ControlResponse: Codable {
  // Visible to the package so the schema module builds one branch per key.
  package enum CodingKeys: String, CodingKey, CaseIterable {
    case status, version, capabilities, rules, rule
  }

  /// Ignores keys it does not know; of those it knows, there must be exactly one.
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
  /// The Control API version the service speaks.
  public let apiVersion: Int
  /// The Tiny Bouncer release, such as `0.1.0`.
  public var productVersion: String

  public init(
    filter: FilterState,
    mode: OperationMode,
    activeProfile: String? = nil,
    extensionHealth: ExtensionHealth,
    productVersion: String
  ) {
    self.filter = .known(filter)
    self.mode = .known(mode)
    self.activeProfile = activeProfile
    self.extensionHealth = .known(extensionHealth)
    self.apiVersion = ControlAPI.apiVersion
    self.productVersion = productVersion
  }
}

/// Whether connections are being filtered.
///
/// On the wire: `"running"`, `"off"` or `{"pausedUntil": "2027-01-01T00:00:00Z"}`, the date in ISO
/// 8601 UTC with second precision.
public enum FilterState: Hashable, Sendable {
  case running
  /// Every connection is allowed until the date, then filtering resumes by itself.
  case paused(until: Date)
  case off
}

extension FilterState: Codable {
  private enum CodingKeys: String, CodingKey {
    case pausedUntil
  }

  public init(from decoder: any Decoder) throws {
    if let word = try? decoder.singleValueContainer().decode(String.self) {
      switch word {
      case "running": self = .running
      case "off": self = .off
      default:
        throw DecodingError.dataCorrupted(
          .init(codingPath: decoder.codingPath, debugDescription: "Unknown: \(word)"))
      }
      return
    }
    try decoder.refuseKeys(except: [CodingKeys.pausedUntil])
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let text = try container.decode(String.self, forKey: .pausedUntil)
    guard let date = try? Date(text, strategy: .iso8601) else {
      throw DecodingError.dataCorruptedError(
        forKey: .pausedUntil, in: container, debugDescription: "Not an ISO 8601 date: \(text)")
    }
    self = .paused(until: date)
  }

  public func encode(to encoder: any Encoder) throws {
    switch self {
    case .running, .off:
      var container = encoder.singleValueContainer()
      try container.encode(self == .running ? "running" : "off")
    case .paused(let date):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(date.formatted(.iso8601), forKey: .pausedUntil)
    }
  }
}

/// What happens to a connection no rule covers.
public enum OperationMode: String, Hashable, Sendable, Codable, CaseIterable {
  /// Hold the connection and ask the user.
  case alert
  /// Allow it without asking.
  case silentAllow
  /// Deny it without asking.
  case silentDeny
}

/// Whether the system extension that filters connections is working.
public enum ExtensionHealth: String, Hashable, Sendable, Codable, CaseIterable {
  case healthy
  /// Installed, but waiting for the user to allow it in System Settings.
  case needsUserApproval
  /// Running, but something keeps it from filtering as configured, such as unreadable rules.
  case degraded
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
