import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

extension ToolDefinition {
  /// Wraps `explainVerdict`; the arguments are the connection it describes.
  static let explainVerdict = ToolDefinition(
    name: "explain_verdict", call: .explainVerdict,
    description: """
      Say what the firewall would do now with a connection, which need not exist, and why: the \
      verdict (allow, deny or ask), what decided it (a rule by id and revision, the mode when no \
      rule covers the connection, or the filter while it is off or paused), the other rules that \
      cover it with the precedence step each lost on, and the rules that would cover it but are \
      disabled, in another profile or expired. Describe the app by codeID or path, the far end \
      by hostname, address or both, and the port. A rule about a code ID does not cover a \
      connection described only by its path, nor the reverse. Read-only; calls the Control \
      API's explainVerdict.
      """,
    annotations: .readOnly,
    parameters: [
      "codeID": "The app's code ID: EXAMPLE123/com.example.app, apple/com.apple.Safari, or "
        + "cdhash/ and 40 lowercase hexadecimal digits.",
      "path": "The app's executable path.",
      "hostname": "The hostname the app connects to; give it, address, or both.",
      "address": "The IP address of the far end; give it, hostname, or both.",
      "port": "The port: the remote one going out, the local one coming in. Required for tcp "
        + "and udp, left out for icmp.",
      "protocol": "tcp, udp or icmp; tcp unless given.",
      "direction": "outgoing (this Mac connects) or incoming (it accepts); outgoing unless given.",
      "owner": "Whose process it is: me, system or otherUser; me unless given.",
    ]
  ) { arguments, client throws(ControlError) in
    let explanation = try await client.explainVerdict(
      arguments.decode(DescribedConnection.self))
    return try .answer(explanation, text: ToolText.text(of: explanation))
  }
}

extension ToolText {
  /// An explanation: one label and value per line, then the rules that did not decide as tables.
  /// Every value from the service is escaped.
  static func text(of explanation: VerdictExplanation) -> String {
    let decider: String =
      switch explanation.decidedBy {
      case .known(.rule):
        explanation.rule.map { "rule \($0.id.uuidString), revision \($0.revision)" } ?? "a rule"
      case .known(.mode): "the mode, because no rule in force covers the connection"
      case .known(.filter): "the filter, which allows every connection while off or paused"
      case .unknown(let value): "unknown: \(value)"
      }
    var lines: [(label: String, value: String)] = [
      ("Verdict", explanation.verdict.shown(\.rawValue)),
      ("Decided by", decider),
      ("Mode", explanation.mode.shown(\.rawValue)),
      (
        "Filter",
        explanation.filter.shown {
          switch $0 {
          case .running: "running"
          case .off: "off"
          case .paused(let until): "paused until \(until.formatted(.iso8601))"
          }
        }
      ),
    ]
    if let rule = explanation.rule, rule.action == .ask, explanation.verdict != .known(.ask) {
      lines.append(
        ("Note", "the rule asks; outside alert mode an ask rule gets the mode's verdict"))
    }
    if let issue = explanation.storeIssue {
      lines.append(
        ("Saved policy", "not read (\(issue.shown(\.rawValue))); explained without saved rules"))
    }
    var text = fields(lines)
    if !explanation.outranked.isEmpty {
      text += "Other rules that cover it, best first:\n"
      text += list(
        explanation.outranked, noun: "rules", header: ["ID", "REV", "ACTION", "LOST ON"],
        row: {
          [
            $0.id.uuidString, String($0.revision), $0.action.rawValue,
            $0.lostOn?.shown(\.rawValue) ?? "",
          ]
        })
    }
    if !explanation.inactive.isEmpty {
      text += "Rules that would cover it but are not in force:\n"
      text += list(
        explanation.inactive, noun: "rules", header: ["ID", "REV", "ACTION", "BECAUSE"],
        row: {
          [
            $0.id.uuidString, String($0.revision), $0.action.rawValue,
            $0.inactiveBecause?.shown(\.rawValue) ?? "",
          ]
        })
    }
    return text
  }
}
