import UntrustedText

/// A flow record as one line of `key=value` text, for the log and the app.
///
/// The code ID and issue label are escaped with `TerminalText`, as a signing id is whatever the
/// code's builder chose. The line holds nothing private: no hostname, address or path.
public enum FlowLine {
  /// Longest code ID or issue label shown, in Unicode scalars.
  public static let valueLimit = 300

  public static func text(_ record: FlowRecord) -> String {
    var parts = [
      "verdict=\(record.verdict.rawValue)",
      "proto=\(protocolName(record.socketProtocol))",
      "dir=\(directionName(record.direction))",
      "port=\(record.remotePort.map(String.init) ?? "none")",
      "hostname=\(record.hasHostname ? "yes" : "no")",
    ]
    switch record.identity {
    case .code(let codeID, let anchor):
      parts.append("code=\(codeID.map(escaped) ?? "none")")
      parts.append("anchor=\(escaped(anchor))")
    case .issue(let label):
      parts.append("identity=\(escaped(label))")
    case .pending: parts.append("identity=pending")
    case .gone: parts.append("identity=gone")
    case .noToken: parts.append("identity=noToken")
    case .skipped: parts.append("identity=skipped")
    }
    switch record.identity {
    case .pending, .skipped, .noToken: break
    default: parts.append("lookup=\(record.lookupMicroseconds.map(milliseconds) ?? "cached")")
    }
    if record.onBehalfOfApp { parts.append("onBehalf=yes") }
    return parts.joined(separator: " ")
  }

  /// Microseconds as milliseconds with three decimals, such as `2.310ms`.
  public static func milliseconds(_ microseconds: Int64) -> String {
    let value = max(microseconds, 0)
    let fraction = String(value % 1000)
    return "\(value / 1000).\(String(repeating: "0", count: 3 - fraction.count))\(fraction)ms"
  }

  static func protocolName(_ number: Int32) -> String {
    switch number {
    case 6: "tcp"
    case 17: "udp"
    default: String(number)
    }
  }

  static func directionName(_ direction: FlowDirection) -> String {
    switch direction {
    case .outbound: "out"
    case .inbound: "in"
    case .unknown: "any"
    }
  }

  private static func escaped(_ text: String) -> String {
    TerminalText.sanitized(text, limit: valueLimit)
  }
}
