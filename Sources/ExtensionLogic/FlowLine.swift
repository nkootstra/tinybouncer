import Foundation
import Identity
import UntrustedText

/// A flow record as one line of `key=value` text, for the log and the app.
///
/// The code ID and issue label are escaped with `TerminalText`, as a signing id is whatever the
/// code's builder chose. The line holds nothing private: no hostname, address or path. A lookup
/// adds `lookup(_:pid:executable:)`, which names the executable's file but not its folder.
public enum FlowLine {
  /// Longest code ID or issue label shown, in Unicode scalars.
  public static let valueLimit = 300
  /// Longest executable file name shown, in Unicode scalars.
  public static let nameLimit = 64
  /// Longest path shown, in Unicode scalars.
  public static let pathLimit = 1024

  /// Where a lookup the cache did not answer spent its time and where it stopped, and which
  /// executable it was about, as `key=value` text to follow `text(_:)` in the log.
  ///
  /// `attempts` holds one trace for each `LookupPath` tried, in order. `path=` names the one whose
  /// answer was taken, the last. Each path tried then lists its steps' times in order under its
  /// own name (`dynamic=`, `disk=`). After a path the lookup fell back from, `fallbackStep=` and
  /// `fallbackStatus=` give the step that caused it and what the system returned there. When the
  /// last path's step failed, `step=` names it and `status=` gives the status. A status is `none`
  /// when the answer was refused rather than an error.
  ///
  /// `executable` is the executable's path, or the `errno` reading it failed with (`pathError=`).
  /// Of the path, only its `ExecutablePlace` and its file name (`exe=`, last, escaped, with spaces
  /// and `=` spelled out so it cannot forge a field) are given: a folder can name a person or a
  /// project, so the whole path belongs in the log as private, through `path(_:)`.
  public static func lookup(
    _ attempts: [LookupTrace], pid: Int32, executable: Result<String, ExecutablePathError>?
  ) -> String {
    var parts = ["path=\(attempts.last?.path.rawValue ?? "none")"]
    for (index, attempt) in attempts.enumerated() {
      parts.append(
        "\(attempt.path.rawValue)="
          + (attempt.timings.isEmpty
            ? "none"
            : attempt.timings.map { "\($0.step.rawValue):\(milliseconds($0.microseconds))" }
              .joined(separator: ",")))
      guard let stop = attempt.stop else { continue }
      let last = index == attempts.count - 1
      parts.append("\(last ? "step" : "fallbackStep")=\(stop.step.rawValue)")
      parts.append(
        "\(last ? "status" : "fallbackStatus")=\(stop.status.map(String.init) ?? "none")")
    }
    parts.append("pid=\(pid)")
    switch executable {
    case .success(let path):
      parts.append("place=\(ExecutablePlace(path: path).rawValue)")
      parts.append("exe=\(word(fileName(path)))")
    case .failure(let error):
      parts.append("pathError=\(error.code)")
    case nil: break
    }
    return parts.joined(separator: " ")
  }

  /// `path` escaped and cut off, for the log's private part.
  public static func path(_ path: String) -> String {
    TerminalText.sanitized(path, limit: pathLimit)
  }

  /// The last component of `path`, or `path` itself when it has none.
  private static func fileName(_ path: String) -> String {
    path.split(separator: "/").last.map(String.init) ?? path
  }

  /// `text` escaped, cut off at `nameLimit`, and with spaces and `=` spelled out as `\u{…}`, so it
  /// reads as one value.
  private static func word(_ text: String) -> String {
    var result = ""
    for scalar in TerminalText.sanitized(text, limit: nameLimit).unicodeScalars {
      switch scalar {
      case " ": result += "\\u{20}"
      case "=": result += "\\u{3D}"
      default: result.unicodeScalars.append(scalar)
      }
    }
    return result
  }

  /// What the filter did with the flow (`verdict=`), what the system told about it, and who
  /// opened it.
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

  /// What the rules decided for `record`, to end its line after `text(_:)` and any lookup
  /// details; nil until they were asked. `policy=` is allow, deny, ask, or none when they were not
  /// asked; `rule=` the deciding rule's id, or none; `reason=` a `PolicyReason`; `stage=` shadow,
  /// where only the development filter drops, or enforce, where a deny rule does.
  public static func policy(_ record: FlowRecord) -> String? {
    guard let policy = record.policy else { return nil }
    return
      "policy=\(policy.verdict?.rawValue ?? "none") rule=\(policy.ruleID?.uuidString ?? "none")"
      + " reason=\(policy.reason.rawValue) stage=\(policy.stage.rawValue)"
  }

  /// The counters as lines of text: flows, lookups with their average and longest time, and the
  /// failures by kind, most frequent first, with their keys escaped.
  public static func counters(_ counters: FlowCounters) -> [String] {
    var lines = [
      "flows=\(counters.flowsSeen) dropped=\(counters.flowsDropped)"
        + " hostnameMissing=\(counters.hostnameMissing)",
      "lookups=\(counters.lookups) cached=\(counters.cacheHits) skipped=\(counters.lookupsSkipped)",
      "wouldDrop=\(counters.policyWouldDrop) ruleDropped=\(counters.policyDropped)"
        + " held=\(counters.flowsHeld) timedOut=\(counters.resumedByTimeout)"
        + " overflow=\(counters.overflowed) stopped=\(counters.resumedOnStop)",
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
