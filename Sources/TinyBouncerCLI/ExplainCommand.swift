import ArgumentParser
import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

struct ExplainVerdictCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "explain",
    abstract: "Say what the firewall would do with a connection now, and why.",
    discussion: """
      Calls explainVerdict. The connection need not exist: describe the app, the far end and the \
      port, and the answer names the verdict, what decided it (a rule, by id and revision; the \
      mode, when no rule covers the connection; or the filter, while it is off or paused), the \
      other rules that cover the connection and the step each lost on, and the rules that would \
      cover it but are disabled, in another profile or expired. It changes nothing, and exits 0 \
      whatever the verdict.

      --app takes a code ID (EXAMPLE123/com.example.app) or, starting with /, an executable path. A \
      rule about a code ID does not cover a connection described by its path, nor the reverse.
      """)

  @Option(
    help: "The app: its code ID, or its executable path starting with /.", transform: parseApp)
  var app: ProcessIdentity?

  @Option(help: "The hostname the app asks for.")
  var host: String?

  @Option(help: "The IP address of the far end.", transform: parseAddress)
  var ip: InternetAddress?

  @Option(help: "The port: the remote one going out, the local one coming in.")
  var port: UInt16

  @Option(name: .customLong("protocol"), help: "tcp or udp.")
  var networkProtocol: ExplainedProtocol = .tcp

  @Option(help: "out for a connection this Mac opens, in for one it accepts.")
  var direction: ExplainedDirection = .out

  @Option(help: "Whose process it is: me, system or otherUser.")
  var owner: ProcessOwner = .me

  @OptionGroup var format: FormatOptions

  func validate() throws {
    guard host != nil || ip != nil else {
      throw ValidationError("Name the far end with --host, --ip or both.")
    }
  }

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let explanation = try await client.explainVerdict(
      DescribedConnection(
        codeID: app?.codeID, path: app?.path, hostname: host, address: ip,
        port: port, protocol: networkProtocol.value, direction: direction.value, owner: owner))
    try output.show(.explanation(explanation), text: ExplainText.text(explanation))
    return ExitStatus.success
  }
}

/// `--protocol`: the protocols with ports, which every explained connection has here.
enum ExplainedProtocol: String, ExpressibleByArgument, CaseIterable {
  case tcp, udp

  var value: NetworkProtocol {
    switch self {
    case .tcp: .tcp
    case .udp: .udp
    }
  }
}

/// `--direction`, in the words `rules list` shows traffic in.
enum ExplainedDirection: String, ExpressibleByArgument, CaseIterable {
  case out, `in`

  var value: Direction {
    switch self {
    case .out: .outgoing
    case .in: .incoming
    }
  }
}

extension ProcessOwner: ExpressibleByArgument {}

/// A path starting with `/`, or a code ID in a form a rule can name: a spelling no process has
/// is a usage error, not an explanation of a connection no rule could cover.
private func parseApp(_ text: String) throws -> ProcessIdentity {
  if text.hasPrefix("/") { return ProcessIdentity(codeID: nil, path: text) }
  guard let codeID = CodeID(text) else {
    throw ValidationError(
      "Not a code ID or a path: write <team id>/<signing id> with a ten-character team id, "
        + "apple/<signing id>, cdhash/ and 40 lowercase hexadecimal digits, or a path "
        + "starting with /.")
  }
  return ProcessIdentity(codeID: codeID, path: nil)
}

private func parseAddress(_ text: String) throws -> InternetAddress {
  guard let address = InternetAddress(text) else {
    throw ValidationError("Not an IP address: write it like 192.0.2.7 or 2001:db8::1.")
  }
  return address
}

/// An explanation for a person: the verdict and what decided it, then the rules that lost and
/// the rules not in force, each a table whose cells `TerminalText.table` escapes.
enum ExplainText {
  static func text(_ explanation: VerdictExplanation) -> String {
    var rows = [
      ["Verdict", explanation.verdict.shown(\.rawValue)],
      ["Decided by", decider(of: explanation)],
      ["Mode", explanation.mode.shown(\.rawValue)],
      ["Filter", explanation.filter.shown(filterText)],
    ]
    if let issue = explanation.storeIssue {
      rows.append(["Saved policy", "not read: \(issue.shown(\.rawValue))"])
    }
    var text = TerminalText.table(rows)
    if let rule = explanation.rule, rule.action == .ask, explanation.verdict != .known(.ask) {
      text += "The rule asks, and outside alert mode an ask rule gets the mode's verdict.\n"
    }
    if explanation.storeIssue != nil {
      text += "The saved rules could not be read, so this explains the policy without them.\n"
    }
    if !explanation.outranked.isEmpty {
      text += "\nOther rules that cover it, best first:\n"
      text += table(explanation.outranked, last: "LOST ON") { $0.lostOn?.shown(\.rawValue) }
    }
    if !explanation.inactive.isEmpty {
      text += "\nRules that would cover it but are not in force:\n"
      text += table(explanation.inactive, last: "BECAUSE") {
        $0.inactiveBecause?.shown(\.rawValue)
      }
    }
    return text
  }

  private static func decider(of explanation: VerdictExplanation) -> String {
    switch explanation.decidedBy {
    case .known(.rule):
      guard let rule = explanation.rule else { return "a rule" }
      return "rule \(rule.id.uuidString), revision \(rule.revision)"
    case .known(.mode): return "the mode: no rule in force covers the connection"
    case .known(.filter): return "the filter: off or paused, it allows everything"
    case .unknown(let value): return "unknown: \(value)"
    }
  }

  private static func filterText(_ filter: FilterState) -> String {
    switch filter {
    case .running: "running"
    case .off: "off"
    case .paused(let until): "paused until \(until.formatted(.iso8601))"
    }
  }

  private static func table(
    _ rules: [ExplainedRule], last: String, reason: (ExplainedRule) -> String?
  ) -> String {
    TerminalText.table(
      [["ID", "REVISION", "ACTION", last]]
        + rules.map {
          [$0.id.uuidString, String($0.revision), $0.action.rawValue, reason($0) ?? ""]
        })
  }
}
