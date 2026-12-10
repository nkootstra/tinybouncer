import ControlAPI
import Foundation
import TinyBouncerCore

/// The lines the system extension logs about the policy service it hosts, category `service`,
/// so a real install shows it works. Each is made of values from closed sets, numbers and ids the
/// extension made, so every one may be public: no request content, nothing a peer chose.
public enum ServiceLog {
  /// What the service serves at start, as its own `getStatus` and `listRules` answered, and
  /// whether it runs degraded, which the extension logs as a fault.
  public static func started(status: FirewallStatus, rules: Int?) -> (text: String, degraded: Bool)
  {
    let count = rules.map(String.init) ?? "unknown"
    if let issue = status.storeIssue {
      return (
        "Service started DEGRADED: the policy store cannot be read (\(name(issue)));"
          + " no rules, alert mode, agent access off, every write refused", true
      )
    }
    return (
      "Service started: rules=\(count) mode=\(name(status.mode))"
        + " filter=\(filter(status.filter)) agentAccess=\(status.agentAccess.map(name) ?? "unknown")",
      false
    )
  }

  /// A connection the extension accepted, and what it is served as.
  public static func connected(_ grant: ControlGrant, session: UUID, pid: Int32) -> String {
    "Connection \(grant.label) kind=\(grant.kind.rawValue) role=\(grant.role.rawValue)"
      + " pid=\(pid) session=\(session.uuidString)"
  }

  /// One request a connection made and how it was answered.
  public static func served(_ call: ServedCall, _ grant: ControlGrant, session: UUID) -> String {
    "Served \(call.text) to \(grant.label) role=\(grant.role.rawValue) session=\(session.uuidString)"
  }

  /// Whether `call` was refused for who asked or how much: what the extension logs as an error.
  public static func isRefusal(_ call: ServedCall) -> Bool {
    switch call.result {
    case .ok: false
    case .failure(let code): ["notPermitted", "agentAccessOff", "rateLimited"].contains(code)
    }
  }

  private static func filter(_ state: Open<FilterState>) -> String {
    switch state {
    case .known(.running): "running"
    case .known(.off): "off"
    case .known(.paused): "paused"
    case .unknown: "unknown"
    }
  }

  private static func name<Value: ExtensibleValue & RawRepresentable<String>>(
    _ value: Open<Value>
  ) -> String {
    switch value {
    case .known(let known): known.rawValue
    case .unknown: "unknown"
    }
  }
}
