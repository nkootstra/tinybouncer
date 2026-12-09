import ArgumentParser
import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

struct AuditCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "audit",
    abstract: "List the recorded writes, newest first: who, what and how it came out.",
    discussion: """
      Calls listAudit. The service records every change made, proposed or refused, and every \
      proposal approved, rejected or expired; not reads or dry runs. CLAIMS TO BE is what the \
      caller said about itself, which nothing checks. --verbose shows each entry in full, in \
      three parts: what the host verified, what it observed best effort, and what the caller \
      claimed. When older entries pass the same options, the last line names the entry to \
      continue from with --before.
      """)

  @Option(
    help: ArgumentHelp(
      "Only entries from this moment on: an ISO 8601 date or time, or a duration ago such as "
        + "30m, 24h or 7d.",
      valueName: "date-or-duration"),
    transform: Since.init)
  var since: Since?

  @Option(help: "Only entries whose verified caller has this name, such as cli or mcp.")
  var actor: String?

  @Option(help: "Only entries from this session: one connection's calls.", transform: parseID)
  var session: UUID?

  @Option(help: "At most this many entries, from 1 to 1000; 100 unless given.")
  var limit: Int?

  @Option(
    help: ArgumentHelp(
      "Only entries older than this entry: the id an earlier page said to continue from.",
      valueName: "entry-id"),
    transform: parseID)
  var before: UUID?

  @Flag(help: "Show each entry in full, with what was verified, observed and claimed.")
  var verbose = false

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let query = AuditQuery(
      since: since?.date(now: Date()), actor: actor, session: session, limit: limit,
      before: before)
    let (entries, page) = try await client.audit(query: query)
    try output.show(
      .audit(entries, page: page),
      text: (verbose ? AuditText.detail(entries) : AuditText.table(entries))
        + page.note + AuditText.continuation(page))
    return ExitStatus.success
  }
}

/// `--since`: a moment, or how long ago.
enum Since {
  case date(Date)
  case ago(TimeInterval)

  init(_ text: String) throws {
    if let date = Date(iso8601Text: text) {
      self = .date(date)
    } else if let date = try? Date(text, strategy: Date.ISO8601FormatStyle().year().month().day()) {
      self = .date(date)
    } else if let unit = text.last, let count = Int(text.dropLast()), count >= 0,
      let seconds: TimeInterval = ["s": 1, "m": 60, "h": 3600, "d": 86400][unit]
    {
      self = .ago(TimeInterval(count) * seconds)
    } else {
      throw ValidationError(
        "Not a date or a duration: give 2026-12-01, 2026-12-01T09:00:00Z, 90s, 30m, 24h or 7d.")
    }
  }

  func date(now: Date) -> Date {
    switch self {
    case .date(let date): date
    case .ago(let interval): now.addingTimeInterval(-interval)
    }
  }
}

/// How `audit` shows entries to a person, escaped. Each part of who made a change is kept under
/// its own heading, so a claim is never read as something the host checked.
enum AuditText {
  static func table(_ entries: [AuditEntry]) -> String {
    guard !entries.isEmpty else { return "No audit entries.\n" }
    return TerminalText.table(
      [["TIME", "ACTOR", "KIND", "ROLE", "ACTION", "RESULT", "RULE", "PROPOSAL", "CLAIMS TO BE"]]
        + entries.map { entry in
          let actor = entry.actor
          return [
            entry.at.iso8601Text, actor.identity.name, actor.identity.kind.shown(\.rawValue),
            actor.role?.shown(\.rawValue) ?? "", entry.action.shown(\.rawValue),
            entry.result.shown(\.rawValue), entry.ruleID?.uuidString ?? "",
            entry.proposalID?.uuidString ?? "", claim(actor.claimedClient) ?? "",
          ]
        })
  }

  /// How to read on, when older entries pass the same options; empty when none do.
  static func continuation(_ page: AuditPage) -> String {
    guard let next = page.nextBefore else { return "" }
    return "Older entries: run again with --before \(next.uuidString) and the same options.\n"
  }

  static func detail(_ entries: [AuditEntry]) -> String {
    guard !entries.isEmpty else { return "No audit entries.\n" }
    return entries.map(detail).joined(separator: "\n")
  }

  private static func detail(_ entry: AuditEntry) -> String {
    let actor = entry.actor
    let identity = actor.identity
    var text = "Entry \(entry.id.uuidString)\n"
    var what = [
      ["Time", entry.at.iso8601Text],
      ["Action", entry.action.shown(\.rawValue)],
      ["Result", entry.result.shown(\.rawValue)],
    ]
    if let ruleID = entry.ruleID { what.append(["Rule", ruleID.uuidString]) }
    if let proposalID = entry.proposalID { what.append(["Proposal", proposalID.uuidString]) }
    if let added = entry.added { what.append(["New rules", String(added)]) }
    if let skipped = entry.skipped { what.append(["Skipped", String(skipped)]) }
    text += indented(what)

    var verified = [
      ["Kind", identity.kind.shown(\.rawValue)],
      ["Name", identity.name],
      ["Session", identity.session.uuidString],
      ["Role", actor.role?.shown(\.rawValue) ?? "none: the service itself"],
    ]
    if let user = identity.user { verified.append(["User", "\(user.name) (\(user.id))"]) }
    if let code = identity.code {
      for (label, value) in [
        ("Code ID", code.codeID), ("Signing ID", code.signingID), ("Team ID", code.teamID),
        ("CDHash", code.cdhash),
      ] {
        if let value { verified.append([label, value]) }
      }
    }
    text += "Verified\n" + indented(verified)

    text += "Observed (best effort)\n"
    if let observed = identity.observed {
      var rows: [[String]] = []
      if let path = observed.path { rows.append(["Path", path]) }
      if let pid = observed.pid { rows.append(["Process ID", String(pid)]) }
      for (index, parent) in (observed.launchedBy ?? []).enumerated() {
        // The signature first, so cutting a long path short never hides it.
        let signed = parent.codeID.map { "\($0), " } ?? ""
        rows.append([index == 0 ? "Launched by" : "", signed + parent.path])
      }
      if let terminal = observed.terminal {
        rows.append(["Terminal", terminal ? "yes" : "no"])
      }
      text += rows.isEmpty ? "  nothing\n" : indented(rows)
    } else {
      text += "  nothing\n"
    }

    text += "Claimed\n"
    if let claimed = actor.claimedClient {
      text += indented([["Name", claimed.name], ["Version", claimed.version]])
    } else {
      text += "  nothing\n"
    }

    if let before = entry.before { text += "Before\n" + RuleText.table([before]) }
    if let after = entry.after { text += "After\n" + RuleText.table([after]) }
    return text
  }

  /// What the caller claimed to be, in one cell; nil when it claimed nothing.
  private static func claim(_ claimed: ClaimedClient?) -> String? {
    claimed.map { "\($0.name) \($0.version)" }
  }

  /// Label and value rows, escaped and indented under a heading.
  private static func indented(_ rows: [[String]]) -> String {
    TerminalText.table(rows).split(separator: "\n", omittingEmptySubsequences: false)
      .dropLast().map { "  " + $0 + "\n" }.joined()
  }
}
