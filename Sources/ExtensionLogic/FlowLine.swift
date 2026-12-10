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

  /// The counters as lines of text: flows, lookups with their average and longest time, and the
  /// failures by kind, most frequent first, with their keys escaped.
  public static func counters(_ counters: FlowCounters) -> [String] {
    var lines = [
      "flows=\(counters.flowsSeen) dropped=\(counters.flowsDropped)"
        + " hostnameMissing=\(counters.hostnameMissing)",
      "lookups=\(counters.lookups) cached=\(counters.cacheHits) skipped=\(counters.lookupsSkipped)",
    ]
    if counters.lookups > 0 {
      let average = counters.lookupMicrosecondsTotal / Int64(counters.lookups)
      lines[1] +=
        " average=\(milliseconds(average)) longest=\(milliseconds(counters.lookupMicrosecondsMax))"
    }
    let failures = counters.failures.sorted { ($1.value, $0.key) < ($0.value, $1.key) }
    if !failures.isEmpty {
      lines.append(
        "failures: " + failures.map { "\(escaped($0.key))=\($0.value)" }.joined(separator: " "))
    }
    return lines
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
