import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore

/// The facts the app states before Touch ID when a person approves a proposal: a short checklist,
/// each line a check or a caution about what approving would allow, and one sentence for the
/// outcome. Derived only from what the proposal holds and whether the extension verified who asked;
/// it decides nothing, since the service still gates every change.
///
/// A line is in the app's words with at most a program, a host or a path in it, escaped with
/// `TerminalText`; nothing the requester wrote as a reason, a note or a claimed name is in it.
/// The time words need a clock, so they are made by `lines(now:calendar:)` and
/// `outcome(now:calendar:)`, which take it as an argument.
public struct ApprovalChecks: Hashable, Sendable {
  public enum Level: Hashable, Sendable {
    /// A narrow, limited or verified fact.
    case check
    /// Something wide, unlimited or unverified, that the person should weigh.
    case caution
  }

  public struct Line: Hashable, Sendable {
    public let level: Level
    public let text: String
  }

  private enum Part: Hashable, Sendable {
    case rule(RuleDefinition, lifetime: RuleLifetime?)
    case other(String)
  }

  private let parts: [Part]
  /// Who asked as the extension verified it, in the app's words; nil when it could not be.
  private let verifiedRequester: String?

  /// - Parameter filing: The audit entry that filed `proposal`, nil when it was not found: then
  ///   who asked is not verified.
  public init(_ proposal: Proposal, filing: AuditEntry?) {
    parts = proposal.changes.map { change in
      switch change {
      case .known(.addRule(let rule)): .rule(rule.definition, lifetime: rule.lifetime)
      case .known(.updateRule(_, _, let set)) where set.definition != nil:
        .rule(set.definition!, lifetime: set.lifetime)
      case let change: .other(ProposalWords.kind(of: change))
      }
    }
    verifiedRequester = filing.map { ProposalWords.kind($0.actor.identity.kind) }
  }

  /// The checklist, the requester last.
  public func lines(now: Date, calendar: Calendar = .current) -> [Line] {
    var lines: [Line] = []
    for (index, part) in parts.enumerated() {
      let prefix = parts.count > 1 ? "Change \(index + 1): " : ""
      switch part {
      case .rule(let definition, let lifetime):
        let facts = Self.facts(definition, lifetime: lifetime, now: now)
        lines += facts.map { Line(level: $0.level, text: prefix + $0.text) }
      case .other(let kind):
        lines.append(Line(level: .caution, text: prefix + "It would \(kind)."))
      }
    }
    if let kind = verifiedRequester {
      lines.append(Line(level: .check, text: "The extension verified who asked: \(kind)."))
    } else {
      lines.append(
        Line(
          level: .caution,
          text: "Who asked is not verified: the audit log entry that filed this was not found."))
    }
    return lines
  }

  /// What approving allows, such as "ABCDE12345/com.example.app may reach api.example.org:443 for
  /// 1 hour"; nil unless the proposal holds one rule.
  public func outcome(now: Date, calendar: Calendar = .current) -> String? {
    guard parts.count == 1, case .rule(let definition, let lifetime) = parts[0] else { return nil }
    let program = Self.program(definition.process)
    let target = Self.target(definition)
    let sentence =
      switch definition.action {
      case .allow: "\(program) may reach \(target)"
      case .deny: "\(program) may not reach \(target)"
      case .ask: "Tiny Bouncer will ask you before \(program) reaches \(target)"
      }
    return sentence + (lifetime.map { Self.duration($0, now: now) } ?? "")
  }

  // MARK: Words

  private static func facts(_ rule: RuleDefinition, lifetime: RuleLifetime?, now: Date) -> [Line] {
    var lines: [Line] = []
    switch rule.process {
    case .codeID(let codeID):
      lines.append(
        Line(
          level: .check,
          text: "Only this program, by its signature: " + shown(codeID.text, limit: limit)))
    case .path(let path):
      lines.append(
        Line(
          level: .caution,
          text: "A program picked by its file path, not its signature: "
            + shown(path, limit: limit)))
    case .any:
      lines.append(Line(level: .caution, text: "Any program."))
    }
    switch rule.remote {
    case .host(let host):
      lines.append(Line(level: .check, text: "One server: " + shown(host.text, limit: limit)))
    case .ip(let range) where Self.isOneAddress(range):
      lines.append(Line(level: .check, text: "One address: " + shown(range.description)))
    case .ip(let range):
      lines.append(
        Line(level: .caution, text: "A range of addresses: " + shown(range.description)))
    case .domain(let domain):
      lines.append(
        Line(
          level: .caution,
          text: "Every server in the domain " + shown(domain.text, limit: limit)
            + " and its subdomains."))
    case .localNetwork:
      lines.append(Line(level: .caution, text: "Every device on your local network."))
    case .any:
      lines.append(Line(level: .caution, text: "Any server."))
    }
    switch ports(rule.ports) {
    case .one(let port): lines.append(Line(level: .check, text: "One port: \(port)."))
    case .several(let list):
      lines.append(Line(level: .caution, text: "Several ports: \(list)."))
    case .any: lines.append(Line(level: .caution, text: "Any port."))
    }
    switch rule.protocol {
    case .tcp: lines.append(Line(level: .check, text: "TCP only."))
    case .udp: lines.append(Line(level: .check, text: "UDP only."))
    case .icmp: lines.append(Line(level: .caution, text: "ICMP only."))
    case .any: lines.append(Line(level: .caution, text: "Any protocol, TCP and UDP included."))
    }
    if rule.direction != .outgoing {
      lines.append(Line(level: .caution, text: "Incoming connections too."))
    }
    if let lifetime {
      switch lifetime {
      case .forever:
        lines.append(Line(level: .caution, text: "Lasts until you remove it."))
      case .untilQuit:
        lines.append(Line(level: .check, text: "Ends when the program quits."))
      case .untilLogout:
        lines.append(Line(level: .check, text: "Ends when you log out."))
      case .until(let end):
        lines.append(
          end <= now
            ? Line(level: .caution, text: "Its end time has already passed.")
            : Line(level: .check, text: "Ends in \(span(to: end, from: now))."))
      }
    }
    return lines
  }

  /// Most scalars of a program or host shown in a line; enough for any real one.
  private static var limit: Int { RuleWords.identifyingLimit }

  private static func isOneAddress(_ range: IPRange) -> Bool {
    switch range.network {
    case .v4: range.prefixLength == 32
    case .v6: range.prefixLength == 128
    }
  }

  private enum Ports {
    case one(UInt16)
    case several(String)
    case any
  }

  private static func ports(_ match: PortMatch) -> Ports {
    guard let ranges = match.ranges else { return .any }
    if ranges.count == 1, ranges[0].lowerBound == ranges[0].upperBound {
      return .one(ranges[0].lowerBound)
    }
    return .several(ranges.map(\.description).joined(separator: ", "))
  }

  private static func program(_ process: ProcessMatch) -> String {
    switch process {
    case .any: "Any program"
    case .codeID(let codeID): shown(codeID.text, limit: limit)
    case .path(let path): shown(path, limit: limit)
    }
  }

  /// The far end and port: `host:443` for one host or address on one port, else in words.
  private static func target(_ rule: RuleDefinition) -> String {
    let remote: String
    var single = false
    switch rule.remote {
    case .host(let host): (remote, single) = (shown(host.text, limit: limit), true)
    case .ip(let range): (remote, single) = (shown(range.description), true)
    case .domain(let domain): remote = shown(domain.text, limit: limit) + " and its subdomains"
    case .localNetwork: remote = "the local network"
    case .any: remote = "any server"
    }
    switch ports(rule.ports) {
    case .one(let port): return single ? "\(remote):\(port)" : "\(remote), port \(port)"
    case .several(let list): return "\(remote), ports \(list)"
    case .any: return "\(remote), any port"
    }
  }

  private static func duration(_ lifetime: RuleLifetime, now: Date) -> String {
    switch lifetime {
    case .forever: " until you remove the rule"
    case .untilQuit: " until the program quits"
    case .untilLogout: " until you log out"
    case .until(let end):
      end <= now ? " (its end time has passed)" : " for \(span(to: end, from: now))"
    }
  }

  /// A time span in whole units, rounded up: "30 minutes", "1 hour", "2 days".
  static func span(to end: Date, from now: Date) -> String {
    let minutes = max(1, Int((end.timeIntervalSince(now) / 60).rounded(.up)))
    if minutes < 60 { return minutes == 1 ? "1 minute" : "\(minutes) minutes" }
    let hours = (minutes + 59) / 60
    if hours < 24 { return hours == 1 ? "1 hour" : "\(hours) hours" }
    let days = (hours + 23) / 24
    return days == 1 ? "1 day" : "\(days) days"
  }
}
