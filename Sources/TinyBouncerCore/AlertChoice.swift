import Foundation

/// Whether the person lets the connection through or blocks it.
public enum AlertVerdict: String, Hashable, Sendable, Codable, CaseIterable {
  case allow
  case deny
}

/// How much of the far end the answer covers.
public enum AlertServer: String, Hashable, Sendable, Codable, CaseIterable {
  /// The name the program asked for, or the address when it asked for none.
  case thisHost
  /// The name's registrable domain and every subdomain of it (see `RegistrableDomain`).
  case wholeDomain
  case anyServer
}

public enum AlertPort: String, Hashable, Sendable, Codable, CaseIterable {
  case thisPort
  case anyPort
}

/// How long the answer lasts.
///
/// In JSON: `"once"`, `"untilQuit"`, `"untilLogout"`, `"always"` or `{"hours": 2}`.
public enum AlertDuration: Hashable, Sendable {
  /// This connection and no rule: nothing is kept.
  case once
  case hours(Int)
  case untilQuit
  case untilLogout
  case always

  /// The most hours an answer may last; a longer one is `always`.
  public static let maximumHours = 24 * 30
  /// The most hours a narrow answer may last without the person proving they are there.
  public static let narrowHours = 24
}

extension AlertDuration: Codable {
  private enum CodingKeys: String, CodingKey, CaseIterable {
    case hours
  }

  public init(from decoder: any Decoder) throws {
    switch try WordOrTagged<CodingKeys>(from: decoder) {
    case .word("once"): self = .once
    case .word("untilQuit"): self = .untilQuit
    case .word("untilLogout"): self = .untilLogout
    case .word("always"): self = .always
    case .word(let word): throw DecodingError.unknownWord(word, in: decoder)
    case .tagged(.hours, let values):
      let hours = try values.decode(Int.self, forKey: .hours)
      guard (1...Self.maximumHours).contains(hours) else {
        throw DecodingError.dataCorruptedError(
          forKey: .hours, in: values,
          debugDescription: "Hours run from 1 to \(Self.maximumHours): \(hours)")
      }
      self = .hours(hours)
    }
  }

  public func encode(to encoder: any Encoder) throws {
    let word: String
    switch self {
    case .once: word = "once"
    case .untilQuit: word = "untilQuit"
    case .untilLogout: word = "untilLogout"
    case .always: word = "always"
    case .hours(let hours):
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(hours, forKey: .hours)
      return
    }
    var container = encoder.singleValueContainer()
    try container.encode(word)
  }
}

/// The person's answer to a connection alert as a structured choice, never a rule: the rule is
/// built from the alert's own facts, so an answer cannot name another program than the one
/// waiting.
///
/// In JSON an object with `verdict`, `server`, `port` and `duration`; all four are required and
/// nothing else is read.
public struct AlertChoice: Hashable, Sendable, Codable {
  public var verdict: AlertVerdict
  public var server: AlertServer
  public var port: AlertPort
  public var duration: AlertDuration

  public init(
    verdict: AlertVerdict, server: AlertServer, port: AlertPort, duration: AlertDuration
  ) {
    self.verdict = verdict
    self.server = server
    self.port = port
    self.duration = duration
  }

  private enum CodingKeys: String, CodingKey, CaseIterable {
    case verdict, server, port, duration
  }

  public init(from decoder: any Decoder) throws {
    try decoder.refuseKeys(except: CodingKeys.allCases)
    let values = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      verdict: try values.decode(AlertVerdict.self, forKey: .verdict),
      server: try values.decode(AlertServer.self, forKey: .server),
      port: try values.decode(AlertPort.self, forKey: .port),
      duration: try values.decode(AlertDuration.self, forKey: .duration))
  }

  /// Whether the answer widens access so far that the person must be present for it: an allow
  /// that lasts for ever or more than a day, covers a whole domain or any server, or any port.
  /// A deny never needs it, nor does an allow of one host and port for a day or less.
  public var needsPresence: Bool {
    guard verdict == .allow else { return false }
    if server != .thisHost || port == .anyPort { return true }
    switch duration {
    case .always: return true
    case .hours(let hours): return hours > AlertDuration.narrowHours
    case .once, .untilQuit, .untilLogout: return false
    }
  }
}

/// The rule an answer makes.
public struct AlertRule: Hashable, Sendable {
  public var definition: RuleDefinition
  public var lifetime: RuleLifetime
}

/// Why an answer cannot become a rule.
public enum AlertChoiceError: Error, Hashable, Sendable {
  /// The program has no code ID and no path, so a rule could only say "any program".
  case unidentifiedProgram
  /// `wholeDomain` was chosen, but the flow has no name, or its name has no registrable domain.
  case noDomain
  /// `thisHost` was chosen, but the flow has neither a name nor an address.
  case noHost
  /// The hours are outside `1...AlertDuration.maximumHours`.
  case hoursOutOfRange
}

extension AlertChoice {
  /// The rule this answer makes for a flow `connection` waits on, or nil for `once`, which makes
  /// none. A rule covers the program, the connection's owner, protocol and direction, and the
  /// server and port as chosen; its priority is `normal`.
  ///
  /// `now` counts the hours of a lasting answer.
  public func rule(for connection: ConnectionAttempt, at now: Date) throws(AlertChoiceError)
    -> AlertRule?
  {
    if case .hours(let hours) = duration, !(1...AlertDuration.maximumHours).contains(hours) {
      throw AlertChoiceError.hoursOutOfRange
    }
    let lifetime: RuleLifetime
    switch duration {
    case .once: return nil
    case .hours(let hours): lifetime = .until(now.addingTimeInterval(Double(hours) * 3600))
    case .untilQuit: lifetime = .untilQuit
    case .untilLogout: lifetime = .untilLogout
    case .always: lifetime = .forever
    }
    let process: ProcessMatch
    if let codeID = connection.process.codeID {
      process = .codeID(codeID)
    } else if let path = connection.process.path {
      process = .path(path)
    } else {
      throw AlertChoiceError.unidentifiedProgram
    }
    let remote: RemoteMatch
    switch server {
    case .anyServer:
      remote = .any
    case .thisHost:
      if let name = connection.remoteHostname, !name.isEmpty {
        remote = .host(DNSName(name))
      } else if let address = connection.remoteAddress,
        let range = IPRange(network: address, prefixLength: address.bitWidth)
      {
        remote = .ip(range)
      } else {
        throw AlertChoiceError.noHost
      }
    case .wholeDomain:
      guard let name = connection.remoteHostname,
        let domain = RegistrableDomain.of(hostname: name)
      else { throw AlertChoiceError.noDomain }
      remote = .domain(domain)
    }
    let ports: PortMatch
    if port == .anyPort {
      ports = .any
    } else if let port = connection.port {
      ports = .only([PortRange(port)])
    } else {
      ports = .any
    }
    let definition = RuleDefinition(
      process: process, owner: Self.owner(of: connection.owner), remote: remote, ports: ports,
      protocol: Self.protocolMatch(connection.protocol),
      direction: connection.direction == .outgoing ? .outgoing : .incoming,
      action: verdict == .allow ? .allow : .deny, priority: .normal)
    return AlertRule(definition: definition, lifetime: lifetime)
  }

  /// A connection of another user's process only `anyone` matches.
  private static func owner(of owner: ProcessOwner) -> OwnerMatch {
    switch owner {
    case .me: .me
    case .system: .system
    case .otherUser: .anyone
    }
  }

  private static func protocolMatch(_ networkProtocol: NetworkProtocol) -> ProtocolMatch {
    switch networkProtocol {
    case .tcp: .tcp
    case .udp: .udp
    case .icmp: .icmp
    }
  }
}

/// The registrable domain of a hostname: the name a person or company registered, below which
/// they hand out subdomains, such as `example.com` for `api.eu.example.com`.
///
/// A full public suffix list has thousands of entries and changes; this is the smallest approach
/// that fails safe. It treats the last label as the public suffix, except when the last two are
/// a known one: a country code under a generic second level (`co.uk`, `com.au`, `ne.jp`), or a
/// host that gives its own customers subdomains (`github.io`, `herokuapp.com`). Where the list
/// is too short the domain comes out wider than the registrant's, so the answer that uses it
/// asks the person to be present, and the app shows the domain it makes.
public enum RegistrableDomain {
  /// Names whose subdomains belong to different people, so the domain is one label deeper.
  static let sharedHosting: Set<String> = [
    "github.io", "gitlab.io", "herokuapp.com", "appspot.com", "blogspot.com", "cloudfront.net",
    "amazonaws.com", "azurewebsites.net", "azureedge.net", "cloudapp.azure.com", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "fly.dev",
    "onrender.com", "myshopify.com", "s3.amazonaws.com", "elasticbeanstalk.com",
    "trafficmanager.net",
    "repl.co", "glitch.me", "surge.sh", "ngrok.io", "ngrok-free.app", "rhcloud.com",
  ]
  /// Second levels that countries use under their code, as in `co.uk`.
  static let secondLevels: Set<String> = [
    "ac", "co", "com", "edu", "gov", "mil", "net", "org", "ne", "or", "go", "gob", "gv", "ltd",
    "plc", "sch", "nom", "info", "biz",
  ]

  /// The domain, or nil when `hostname` is one label, is itself a public suffix, or is an IP
  /// address.
  public static func of(hostname: String) -> DNSName? {
    let name = DNSName(hostname).text
    guard Hostname.flaw(in: name, wildcardHint: "") == nil,
      InternetAddress(name) == nil
    else { return nil }
    let labels = name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard labels.count >= 2 else { return nil }
    var suffixLength = 1
    for length in stride(from: min(labels.count, 3), through: 2, by: -1) {
      if sharedHosting.contains(labels.suffix(length).joined(separator: ".")) {
        suffixLength = length
        break
      }
    }
    if suffixLength == 1, labels[labels.count - 1].utf8.count == 2,
      secondLevels.contains(labels[labels.count - 2])
    {
      suffixLength = 2
    }
    guard labels.count > suffixLength else { return nil }
    return DNSName(labels.suffix(suffixLength + 1).joined(separator: "."))
  }
}
