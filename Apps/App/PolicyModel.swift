import AppLogic
import ControlAPI
import Foundation
import Observation
import TinyBouncerClient

/// What the app shows of the Control API the system extension serves, read through one
/// `ControlSession` for the app's whole life. A thin client: it reads what the service says and
/// sends what the person asks for, one call each; every decision is the service's.
@MainActor
@Observable
final class PolicyModel {
  /// The app's one client: nil, and nothing ever sent, unless this is the app signed by a team.
  private let session = ControlSession { reachFailed in ControlClient.app(reachFailed: reachFailed)
  }

  private(set) var connection: ConnectionState
  private(set) var status: FirewallStatus?
  private(set) var isRefreshing = false
  /// The proposals as last read; nil until read, or when the last read failed.
  private(set) var board: ProposalBoard?
  /// Why the proposals could not be read, in the app's words.
  private(set) var boardProblem: String?
  private(set) var isReadingProposals = false
  /// The proposal a decision is being sent for; one at a time.
  private(set) var deciding: UUID?
  /// What came of the person's last decision.
  private(set) var lastDecision: DecisionOutcome?

  init() {
    connection = session.connection
  }

  /// Reads the proposals again, with what the tab shows beside them.
  func refreshProposals() async {
    guard !isReadingProposals else { return }
    isReadingProposals = true
    defer { isReadingProposals = false }
    let answer = await session.proposalBoard()
    connection = session.connection
    switch answer {
    case .success(let board):
      self.board = board
      boardProblem = nil
    case .failure(let error):
      board = nil
      boardProblem =
        connection.isConnected
        ? "The proposals could not be read. " + ControlErrorText.sentence(error) : nil
    }
  }

  /// The rules as last read, for the read-only Rules tab.
  private(set) var rules: [RuleColumns] = []
  /// Why the rules could not be read, in the app's words.
  private(set) var rulesProblem: String?

  /// Reads the rules again: one call, `listRules`.
  func refreshRules() async {
    let answer = await session.ruleRows()
    connection = session.connection
    switch answer {
    case .success(let rows):
      rules = rows
      rulesProblem = rows.isEmpty ? "The extension holds no rules." : nil
    case .failure(let error):
      rules = []
      rulesProblem =
        connection.isConnected
        ? "The rules could not be read. " + ControlErrorText.sentence(error)
        : connection.headline + "."
    }
  }

  /// What came of the person's last use of the agent access switch.
  private(set) var agentAccessOutcome: DecisionOutcome?
  private(set) var isSwitchingAgentAccess = false

  /// Turns agent access on, once macOS confirmed the owner is present (`OwnerCheck`), or off at
  /// once: one call, then the status is read again, so the switch shows what the service says.
  func setAgentAccess(on: Bool) async {
    guard !isSwitchingAgentAccess else { return }
    isSwitchingAgentAccess = true
    agentAccessOutcome = await session.setAgentAccess(on ? .on : .off) { reason in
      await OwnerCheck.confirm(reason)
    }
    connection = session.connection
    isSwitchingAgentAccess = false
    await refresh()
  }

  /// Approves the proposal `id` once macOS confirmed the owner is present (`OwnerCheck`): reads
  /// it, asks, and sends `approveProposal` only on a confirmation; then reads the proposals again.
  func approve(_ id: UUID) async {
    guard deciding == nil else { return }
    deciding = id
    lastDecision = await session.approve(proposal: id) { reason in
      await OwnerCheck.confirm(reason)
    }
    connection = session.connection
    deciding = nil
    await refreshProposals()
  }

  /// Rejects the proposal `id`, one call, then reads the proposals again.
  func reject(_ id: UUID) async {
    guard deciding == nil else { return }
    deciding = id
    lastDecision = await session.reject(proposal: id)
    connection = session.connection
    deciding = nil
    await refreshProposals()
  }

  /// Reads the status again; the connection state follows from the answer.
  func refresh() async {
    guard !isRefreshing else { return }
    isRefreshing = true
    defer { isRefreshing = false }
    let answer = await session.call { client in try await client.status() }
    connection = session.connection
    switch answer {
    case .success(let status): self.status = status
    case .failure: if !connection.isConnected { status = nil }
    }
  }
}
