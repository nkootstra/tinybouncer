import Foundation
import Identity

/// What the system extension keeps about one new flow: enough to answer whether the identity
/// lookup works, how long it takes, which flows come without a hostname and what the rules
/// decided, and nothing more.
///
/// It never holds the hostname, the remote address, a path, arguments, environment or payload
/// bytes: records are shown in the app and kept in memory for as long as the extension runs.
public struct FlowRecord: Hashable, Sendable, Codable {
  /// When the flow reached the filter, as the caller read its clock.
  public var time: Date
  public var direction: FlowDirection
  /// The socket's protocol number, such as 6 for TCP and 17 for UDP.
  public var socketProtocol: Int32
  /// The remote port, when the system knew the remote endpoint as the flow opened.
  public var remotePort: UInt16?
  /// Whether the system told the filter the hostname the flow was opened by.
  public var hasHostname: Bool
  public var verdict: FlowVerdict
  /// Who opened the flow: the code behind its source app's audit token.
  public var identity: FlowIdentity
  /// How long the lookup took in microseconds; nil when the cache answered or there was no lookup.
  public var lookupMicroseconds: Int64?
  /// Whether another process, such as a system daemon, created the flow on the source app's
  /// behalf: the flow's process audit token differs from its app audit token.
  public var onBehalfOfApp: Bool
  /// What the rules decided, and whether the filter enforced it; nil until they were asked, as
  /// while the code's identity is looked up for a flow that was not held for it.
  public var policy: PolicyOutcome?

  public init(
    time: Date, direction: FlowDirection, socketProtocol: Int32, remotePort: UInt16?,
    hasHostname: Bool, verdict: FlowVerdict, identity: FlowIdentity,
    lookupMicroseconds: Int64? = nil, onBehalfOfApp: Bool = false, policy: PolicyOutcome? = nil
  ) {
    self.time = time
    self.direction = direction
    self.socketProtocol = socketProtocol
    self.remotePort = remotePort
    self.hasHostname = hasHostname
    self.verdict = verdict
    self.identity = identity
    self.lookupMicroseconds = lookupMicroseconds
    self.onBehalfOfApp = onBehalfOfApp
    self.policy = policy
  }
}

/// What the filter decided for a flow.
public enum FlowVerdict: String, Hashable, Sendable, Codable {
  case allow
  case drop
}

/// Which way a flow goes, as the system reported it.
public enum FlowDirection: String, Hashable, Sendable, Codable {
  case outbound
  case inbound
  /// The system gave no direction.
  case unknown
}

/// Who opened a flow, as far as the extension found out.
///
/// Plain values only, so a record can cross to the app and be shown as text. Identifiers here are
/// still attacker-controlled: show them through `FlowLine`.
public enum FlowIdentity: Hashable, Sendable, Codable {
  /// The lookup is queued and has not finished.
  case pending
  /// The code was found. `codeID` is nil when nothing stable names it, such as unsigned code;
  /// `anchor` is a `SigningAnchor` raw value.
  case code(codeID: String?, anchor: String)
  /// The lookup found the process but no identity to trust; `issue` is `FlowIdentity.label(of:)`.
  case issue(String)
  /// The process exited, or its pid now names another image, before the lookup finished.
  case gone
  /// The flow came without an audit token.
  case noToken
  /// Never looked up: the queue of pending lookups was full and this one was dropped.
  case skipped

  /// The identity a finished lookup gives.
  public init(_ resolution: Resolution) {
    switch resolution {
    case .resolved(let identity, _):
      self = .code(codeID: identity.codeID?.text, anchor: identity.anchor.rawValue)
    case .gone, .failed(.processGone):
      self = .gone
    case .failed(.tokenMissing):
      self = .noToken
    case .failed(let issue):
      self = .issue(Self.label(of: issue))
    }
  }

  /// A short, stable name for `issue`, safe to log in public: the status number of an unnamed
  /// failure is kept (`lookupFailed(100001)` is EPERM), the identities in a comparison are not.
  public static func label(of issue: IdentityIssue) -> String {
    switch issue {
    case .signatureInvalid: "signatureInvalid"
    case .changedOnDisk: "changedOnDisk"
    case .executableUnreadable: "executableUnreadable"
    case .processGone: "processGone"
    case .unsigned: "unsigned"
    case .adHocOnly: "adHocOnly"
    case .appleIdentifierNotPlatform: "appleIdentifierNotPlatform"
    case .identityChangedSinceRule: "identityChangedSinceRule"
    case .cdhashChangedSinceRule: "cdhashChangedSinceRule"
    case .interpreter: "interpreter"
    case .debugged: "debugged"
    case .tokenMissing: "tokenMissing"
    case .lookupFailed(let status): "lookupFailed(\(status))"
    }
  }

  /// The key a finished lookup is counted under in `FlowCounters.failures`, or nil when it gave
  /// an identity or has not finished.
  var failureKey: String? {
    switch self {
    case .issue(let label): label
    case .gone: "gone"
    case .noToken: "noToken"
    case .code, .pending, .skipped: nil
    }
  }
}
