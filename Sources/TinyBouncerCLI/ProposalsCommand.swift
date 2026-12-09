import ArgumentParser
import ControlAPI
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

struct ProposalsCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "proposals",
    abstract: "Read, approve and reject changes waiting for a person.",
    subcommands: [
      ListProposalsCommand.self, ShowProposalCommand.self, ApproveProposalCommand.self,
      RejectProposalCommand.self,
    ])

  func run() throws {
    throw missingSubcommand
  }
}

extension ProposalStatus: ExpressibleByArgument {}

struct ListProposalsCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "list",
    abstract: "List the proposals, oldest first.",
    discussion: """
      Calls listProposals. A change this version cannot read is listed as `unknown change`.
      """)

  @Option(help: "Only proposals with this status.")
  var status: ProposalStatus?

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let proposals = try await client.proposals(query: ProposalQuery(status: status))
    try output.show(.proposals(proposals), text: ProposalText.table(proposals))
    return ExitStatus.success
  }
}

struct ShowProposalCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "show",
    abstract: "Show a proposal: who asked, why in their words, and every change it holds.",
    discussion: "Calls getProposal.")

  @Argument(help: "The proposal's id, as `proposals list` shows it.", transform: parseID)
  var id: UUID

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let proposal = try await client.proposal(id: id)
    try output.show(.proposal(proposal), text: ProposalText.detail(proposal))
    return ExitStatus.success
  }
}

struct ApproveProposalCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "approve",
    abstract: "Make every change of a pending proposal, or none.",
    discussion: """
      Calls getProposal, then approveProposal: the one command that makes two calls. It refuses, \
      without approving, a proposal holding a change this version cannot read, since it could \
      not show you everything approving would change. Needs the editor role.
      """)

  @Argument(help: "The proposal's id, as `proposals list` shows it.", transform: parseID)
  var id: UUID

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    // Changes are fixed when a proposal is filed, so the ones read here are the ones approved.
    let proposal = try await client.proposal(id: id)
    guard proposal.changes.allSatisfy({ if case .known = $0 { true } else { false } }) else {
      output.refuse(
        """
        Not approved: proposal \(id.uuidString) holds a change this version of the tool cannot \
        read, so it cannot show you everything approving would change. Read it with a matching \
        release, or reject it.
        """)
      return ExitStatus.failure
    }
    let resolution = try await client.approveProposal(id: id)
    try output.show(.resolution(resolution), text: ProposalText.resolution(resolution))
    return ExitStatus.success
  }
}

struct RejectProposalCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "reject",
    abstract: "Close a pending proposal without changing anything.",
    discussion: "Calls rejectProposal. Needs the editor role.")

  @Argument(help: "The proposal's id, as `proposals list` shows it.", transform: parseID)
  var id: UUID

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let resolution = try await client.rejectProposal(id: id)
    try output.show(.resolution(resolution), text: ProposalText.resolution(resolution))
    return ExitStatus.success
  }
}

/// How the proposal commands show a proposal to a person, escaped.
enum ProposalText {
  static func table(_ proposals: [Proposal]) -> String {
    guard !proposals.isEmpty else { return "No proposals.\n" }
    return TerminalText.table(
      [["ID", "STATUS", "REQUESTED BY", "CREATED", "EXPIRES", "CHANGES"]]
        + proposals.map { proposal in
          [
            proposal.id.uuidString, status(proposal.status), proposal.requestedBy,
            proposal.createdAt.iso8601Text, proposal.expiresAt.iso8601Text,
            changes(proposal.changes),
          ]
        })
  }

  /// Everything a person needs to decide: who asked and why, in the requester's words and labelled
  /// as theirs, until when, and each change in full.
  static func detail(_ proposal: Proposal) -> String {
    var facts = [
      ["ID", proposal.id.uuidString],
      ["Status", status(proposal.status)],
      ["Requested by", proposal.requestedBy],
      ["Created at", proposal.createdAt.iso8601Text],
      ["Expires at", proposal.expiresAt.iso8601Text],
    ]
    if let resolvedBy = proposal.resolvedBy { facts.append(["Resolved by", resolvedBy]) }
    if let resolvedAt = proposal.resolvedAt {
      facts.append(["Resolved at", resolvedAt.iso8601Text])
    }
    let reason =
      proposal.rationale.isEmpty
      ? "  (none given)"
      : "  " + TerminalText.sanitized(proposal.rationale, limit: Proposal.maximumRationaleLength)
    var text = TerminalText.table(facts) + "\n"
    text += "Reason given by \(TerminalText.sanitized(proposal.requestedBy)):\n\(reason)\n"
    for (index, change) in proposal.changes.enumerated() {
      text += "\nChange \(index + 1) of \(proposal.changes.count): " + self.change(change)
    }
    if proposal.changes.contains(where: { if case .unknown = $0 { true } else { false } }) {
      text += """

        This version cannot show everything this proposal would change, so `proposals approve` \
        refuses it.

        """
    }
    return text
  }

  static func resolution(_ resolution: ProposalResolution) -> String {
    let proposal = resolution.proposal
    var text =
      "Proposal \(proposal.id.uuidString) is \(status(proposal.status)) now."
      + (resolution.rules.isEmpty ? " Nothing was changed.\n" : " Rules it changed:\n")
    if !resolution.rules.isEmpty { text += RuleText.table(resolution.rules) }
    if let auditID = resolution.auditID { text += "Audit entry \(auditID.uuidString).\n" }
    return text
  }

  /// Escaped, for a line of its own.
  private static func status(_ status: Open<ProposalStatus>) -> String {
    TerminalText.sanitized(status.shown(\.rawValue))
  }

  /// The changes in a few words, for the list. A change this version cannot read comes first, so
  /// cutting the cell short never hides it.
  private static func changes(_ changes: [Open<PolicyChange>]) -> String {
    let unknown = changes.filter { if case .unknown = $0 { true } else { false } }
    return (unknown + changes.filter { if case .known = $0 { true } else { false } })
      .map { change in
        switch change {
        case .known(.addRule(let rule)): "add \(rule.definition.action.rawValue) rule"
        case .known(.updateRule): "update rule"
        case .known(.removeRule): "remove rule"
        case .unknown: "unknown change"
        }
      }.joined(separator: ", ")
  }

  /// A heading and the change in full, escaped.
  private static func change(_ change: Open<PolicyChange>) -> String {
    switch change {
    case .known(.addRule(let rule)):
      return "add a rule\n" + RuleText.table(rule)
    case .known(.removeRule(let id, let ifRevision)):
      return "remove rule \(id.uuidString), at revision \(ifRevision)\n"
    case .known(.updateRule(let id, let ifRevision, let set)):
      var text = "update rule \(id.uuidString), at revision \(ifRevision)\n"
      var fields: [[String]] = []
      if let enabled = set.enabled {
        fields.append(["Set state", RuleText.state(enabled: enabled)])
      }
      if let lifetime = set.lifetime {
        fields.append(["Set lifetime", RuleText.lifetime(lifetime)])
      }
      if let notes = set.notes { fields.append(["Set notes", notes]) }
      if !fields.isEmpty { text += TerminalText.table(fields) }
      if let definition = set.definition {
        text += "Set the definition to:\n" + RuleText.table(definition)
      }
      return text
    case .unknown(let value):
      return "unknown change, which this version cannot read:\n  "
        + TerminalText.sanitized("\(value)", limit: 300) + "\n"
    }
  }
}
