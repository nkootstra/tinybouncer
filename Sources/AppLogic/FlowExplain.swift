import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerClient
import TinyBouncerCore

/// The inspector's Explain button: what the firewall would decide now for a recent flow, and why,
/// in plain words. One Control API call, `explainVerdict`; the service decides, this only words it.
public enum FlowExplain {
  /// The connection to ask about for `record`, or nil with the reason in the app's words when the
  /// record does not say enough.
  ///
  /// The path goes along only when no code ID names the program, as the filter does. The owner is
  /// asked as `me`, as the filter does for any person's account; the record does not keep it.
  public static func connection(for record: FlowRecord) -> Result<DescribedConnection, Missing> {
    let networkProtocol: NetworkProtocol
    switch record.socketProtocol {
    case 6: networkProtocol = .tcp
    case 17: networkProtocol = .udp
    case 1, 58: networkProtocol = .icmp
    default: return .failure(.protocolUnknown)
    }
    let direction: Direction
    switch record.direction {
    case .outbound: direction = .outgoing
    // The record keeps the remote port; an incoming connection's rules read the local one.
    case .inbound: return .failure(.incoming)
    case .unknown: return .failure(.directionUnknown)
    }
    let hostname = record.hostname.flatMap { $0.isEmpty ? nil : $0 }
    let address = record.remoteAddress.flatMap {
      // The system may add a zone (`fe80::1%en0`), which the rules do not read.
      InternetAddress($0.split(separator: "%", maxSplits: 1).first ?? "")
    }
    guard hostname != nil || address != nil else { return .failure(.noDestination) }
    var codeID: CodeID?
    if case .code(let text?, _) = record.identity { codeID = CodeID(text) }
    let port = networkProtocol == .icmp ? nil : record.remotePort
    if networkProtocol != .icmp, port == nil { return .failure(.noPort) }
    let connection = DescribedConnection(
      codeID: codeID, path: codeID == nil ? record.executablePath : nil, hostname: hostname,
      address: address, port: port, protocol: networkProtocol, direction: direction)
    return connection.problem == nil ? .success(connection) : .failure(.noDestination)
  }

  /// Why a record cannot be explained.
  public enum Missing: Error, Equatable, Sendable {
    case protocolUnknown, incoming, directionUnknown, noDestination, noPort

    public var sentence: String {
      switch self {
      case .protocolUnknown: "The rules cannot describe this protocol."
      case .incoming: "Incoming connections are not explained: the record keeps no local port."
      case .directionUnknown: "The system gave no direction, so the rules cannot describe it."
      case .noDestination:
        "The system gave neither a hostname nor an address that the rules can read."
      case .noPort: "The system gave no port."
      }
    }
  }

  /// What the call came to, as lines of text to show. Every line is the app's own words, except
  /// the rule's id, which is a UUID.
  public struct Outcome: Equatable, Sendable {
    public let succeeded: Bool
    public let lines: [String]
  }

  /// The explanation in the app's words.
  public static func words(_ explanation: VerdictExplanation) -> [String] {
    var lines: [String] = []
    switch explanation.verdict {
    case .known(.allow): lines.append("Would be allowed now.")
    case .known(.deny): lines.append("Would be denied now.")
    case .known(.ask): lines.append("Would ask you now.")
    case .unknown: lines.append("The extension gave a verdict this app does not know.")
    }
    switch explanation.decidedBy {
    case .known(.rule):
      if let rule = explanation.rule {
        lines.append(
          "Decided by \(RuleWords.action(rule.action).lowercased()) rule "
            + "\(rule.id.uuidString.prefix(8)).")
      } else {
        lines.append("Decided by a rule.")
      }
    case .known(.mode):
      lines.append("No rule covers it, so the mode decides: \(mode(explanation.mode)).")
    case .known(.filter):
      lines.append("The filter is off or paused, so every connection is allowed.")
    case .unknown: lines.append("Decided in a way this app does not know.")
    }
    if !explanation.outranked.isEmpty {
      lines.append("\(count(explanation.outranked.count, "other rule")) cover it but rank lower.")
    }
    if !explanation.inactive.isEmpty {
      lines.append(
        "\(count(explanation.inactive.count, "rule")) would cover it but "
          + (explanation.inactive.count == 1 ? "is" : "are") + " not in force.")
    }
    if explanation.storeIssue != nil {
      lines.append("The extension could not read its saved rules, so this uses none.")
    }
    return lines
  }

  private static func mode(_ mode: Open<OperationMode>) -> String {
    switch mode {
    case .known(.alertOnRisk): "ask you only about an unsigned or untrusted program"
    case .known(.alert): "ask you"
    case .known(.silentAllow): "allow without asking"
    case .known(.silentDeny): "deny without asking"
    case .unknown: "unknown to this app"
    }
  }

  private static func count(_ number: Int, _ noun: String) -> String {
    "\(number) \(noun)" + (number == 1 ? "" : "s")
  }
}

extension ControlSession {
  /// What the firewall would decide now for `record`: one call, `explainVerdict`. Nothing is sent
  /// when the record does not say enough.
  public func explain(_ record: FlowRecord) async -> FlowExplain.Outcome {
    switch FlowExplain.connection(for: record) {
    case .failure(let missing):
      return FlowExplain.Outcome(succeeded: false, lines: ["Not explained. " + missing.sentence])
    case .success(let connection):
      switch await call({ client in try await client.explainVerdict(connection) }) {
      case .success(let explanation):
        return FlowExplain.Outcome(succeeded: true, lines: FlowExplain.words(explanation))
      case .failure(let error):
        return FlowExplain.Outcome(
          succeeded: false, lines: ["Not explained. " + ControlErrorText.sentence(error)])
      }
    }
  }
}
