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
  let session = ControlSession { reachFailed in ControlClient.app(reachFailed: reachFailed)
  }

  private(set) var connection: ConnectionState
  /// What the window says about the connection, from it and what Setup shows.
  var connectionWords: ConnectionWords {
    ConnectionWords(connection, setup: setup, gaveUp: retry.hasGivenUp)
  }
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

  // MARK: Checking the connection again

  /// When to check the connection again by itself (`ConnectionRetry`).
  private(set) var retry = ConnectionRetry()
  /// The setup as the window last showed it.
  private(set) var setup = SetupProgress()
  @ObservationIgnored private var windowVisible = true
  @ObservationIgnored private var retryTask: Task<Void, Never>?
  /// Set when a check was asked for while one was under way, so it runs once that one ends.
  @ObservationIgnored private var checkAgain = false

  /// The setup changed: checks at once when it can have brought the extension up, schedules (or
  /// stops) the next retry when whether it should answer changed, and else leaves a waiting retry
  /// alone, so the countdown's ticks do not keep putting it off.
  func setupChanged(to new: SetupProgress) {
    let check = new.connectionCheck(after: setup)
    setup = new
    switch check {
    case .now: checkNow()
    case .reschedule: scheduleRetry()
    case .leave: break
    }
  }

  /// The window became active: checks at once.
  func windowBecameActive() {
    windowVisible = true
    checkNow()
  }

  /// Whether any of the app's windows can be seen; no retries while none can.
  func windowVisibilityChanged(visible: Bool) {
    guard visible != windowVisible else { return }
    windowVisible = visible
    if visible { checkNow() } else { scheduleRetry() }
  }

  /// Starts the backoff over and checks once, or once more after the check under way.
  private func checkNow() {
    retry.restart()
    retryTask?.cancel()
    retryTask = nil
    Task { await refresh() }
  }

  /// Waits as `ConnectionRetry` says, then checks; replaces any retry already waiting.
  private func scheduleRetry() {
    retryTask?.cancel()
    retryTask = nil
    guard
      let wait = retry.wait(
        after: connection, extensionServes: setup.extensionServes, windowVisible: windowVisible)
    else { return }
    retryTask = Task { [weak self] in
      try? await Task.sleep(for: wait)
      guard !Task.isCancelled else { return }
      await self?.refresh()
    }
  }

  /// Takes the connection state the last call left; an answer ends any retry.
  private func noteConnection() {
    connection = session.connection
    if connection.isConnected {
      retry.checked(connection)
      retryTask?.cancel()
      retryTask = nil
    }
  }

  /// Reads the proposals again, with what the page shows beside them.
  func refreshProposals() async {
    guard !isReadingProposals else { return }
    isReadingProposals = true
    defer { isReadingProposals = false }
    let answer = await session.proposalBoard()
    noteConnection()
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

  /// The person's own rules as last read, for the read-only Rules page.
  private(set) var rules: [RuleColumns] = []
  /// The built-in rules as last read, under their headings, each with a switch.
  private(set) var builtInGroups: [BuiltInGroup] = []
  /// Why the rules could not be read, in the app's words, when the extension answered; without
  /// a connection the page shows `connectionWords` as they are now.
  private(set) var rulesProblem: String?

  /// How many rules of the person's own the last read found, built-in rules not counted; nil when
  /// it failed or none was made.
  private(set) var ruleCount: Int?

  /// Reads the rules again: one call, `listRules`.
  func refreshRules() async {
    let answer = await session.ruleList()
    noteConnection()
    switch answer {
    case .success(let list):
      rules = list.yours
      builtInGroups = list.builtIn
      ruleCount = list.count
      rulesProblem = list.isEmpty ? "The extension holds no rules." : nil
    case .failure(let error):
      rules = []
      builtInGroups = []
      ruleCount = nil
      rulesProblem =
        connection.isConnected
        ? "The rules could not be read. " + ControlErrorText.sentence(error) : nil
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
    noteConnection()
    isSwitchingAgentAccess = false
    await refresh()
  }

  /// What came of the person's last use of the narrow allows switch.
  private(set) var narrowAllowOutcome: DecisionOutcome?
  private(set) var isSwitchingNarrowAllow = false

  /// Turns narrow allows by agents on, once macOS confirmed the owner is present (`OwnerCheck`),
  /// or off at once: one call, then the status is read again.
  func setNarrowAllow(on: Bool) async {
    guard !isSwitchingNarrowAllow else { return }
    isSwitchingNarrowAllow = true
    narrowAllowOutcome = await session.setNarrowAllow(on ? .on : .off) { reason in
      await OwnerCheck.confirm(reason)
    }
    noteConnection()
    isSwitchingNarrowAllow = false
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
    noteConnection()
    deciding = nil
    await refreshProposals()
  }

  /// Rejects the proposal `id`, one call, then reads the proposals again.
  func reject(_ id: UUID) async {
    guard deciding == nil else { return }
    deciding = id
    lastDecision = await session.reject(proposal: id)
    noteConnection()
    deciding = nil
    await refreshProposals()
  }

  /// Reads the status again; the connection state follows from the answer, and the next retry
  /// from that. Asked for while a read is under way, it reads once more after it.
  func refresh() async {
    guard !isRefreshing else {
      checkAgain = true
      return
    }
    isRefreshing = true
    repeat {
      checkAgain = false
      let answer = await session.call { client in try await client.status() }
      connection = session.connection
      retry.checked(connection)
      switch answer {
      case .success(let status): self.status = status
      case .failure: if !connection.isConnected { status = nil }
      }
    } while checkAgain
    isRefreshing = false
    scheduleRetry()
  }

  // MARK: The person's own changes

  /// What came of the person's last change from the menu-bar item's controls.
  private(set) var changeOutcome: DecisionOutcome?
  private(set) var isChanging = false

  /// Makes `change`, asking macOS to confirm the owner is present (`OwnerCheck`) unless the
  /// service's dry run calls it tightening; then reads the status again, so the controls show
  /// what the service says.
  func make(_ change: PersonChange) async {
    guard !isChanging else { return }
    isChanging = true
    changeOutcome = await session.make(change) { reason in
      await OwnerCheck.confirm(reason)
    }
    noteConnection()
    isChanging = false
    await refresh()
  }

  /// Switches the built-in rule `row` on or off as `make` does any change (a dry run, then the
  /// owner's Touch ID or password unless it only tightens), and reads the rules again so the
  /// switch shows what the service says. The view asks the person to confirm switching off first.
  func switchBuiltIn(_ row: BuiltInRow, on: Bool) async {
    await make(row.switching(on: on))
    await refreshRules()
  }

  // MARK: Connection alerts

  /// Reads the alerts the extension holds flows for: one call, `listAlerts`. Only the app is
  /// served it.
  func listAlerts() async -> Result<AlertQueue, ControlError> {
    let answer = await session.alertQueue()
    noteConnection()
    return answer
  }

  /// Answers an alert as `session.answer` does: one call, after the owner's Touch ID or password
  /// when the answer is broad or lasting.
  func answerAlert(_ selection: AlertSelection, alert: ConnectionAlert) async -> DecisionOutcome {
    let outcome = await session.answer(selection, alert: alert) { reason in
      await OwnerCheck.confirm(reason)
    }
    noteConnection()
    return outcome
  }

  // MARK: Narrow allows an agent made on its own

  /// The narrow allows in force that agents made without asking, as last read: the agent's
  /// enabled rules, and the audit log only for a rule not placed yet (`AgentAllowTracker`). The
  /// rules list is the cheapest read that stays right when someone removes a rule elsewhere, and
  /// the audit says which of the agent's rules a person approved.
  private(set) var agentAllows: [AgentAllow] = []
  /// The rule an undo is being sent for; one at a time.
  private(set) var undoing: UUID?
  /// What came of the last undo.
  private(set) var undoOutcome: DecisionOutcome?
  @ObservationIgnored private var allowTracker = AgentAllowTracker()

  /// Reads the narrow allows again: `listRules`, and `listAudit` only when a rule is new. A
  /// failed read leaves what was read before, so nothing is announced twice.
  func refreshAgentAllows() async {
    let now = Date()
    guard case .success(let rules) = await session.agentRules() else {
      noteConnection()
      return
    }
    if allowTracker.needsAudit(for: rules, at: now),
      case .success(let audit) = await session.recentAudit(at: now)
    {
      allowTracker.place(rules, among: audit.entries, complete: audit.complete, at: now)
    }
    noteConnection()
    agentAllows = allowTracker.active(in: rules, at: now)
  }

  /// Removes a narrow allow the person did not want: one call, no Touch ID, since it only takes
  /// traffic away; then reads the allows again.
  func undo(_ allow: AgentAllow) async {
    await undo(rule: allow.id, revision: allow.revision)
  }

  /// `undo(_:)` for a rule a notification names.
  func undo(rule id: UUID, revision: Int) async {
    // One at a time: a second one waits its turn rather than being dropped.
    while undoing != nil { try? await Task.sleep(for: .milliseconds(100)) }
    undoing = id
    undoOutcome = await session.undo(rule: id, revision: revision)
    noteConnection()
    undoing = nil
    await refreshAgentAllows()
  }

  // MARK: Watching

  @ObservationIgnored private var schedule = PollingSchedule()
  @ObservationIgnored private var watcher: Task<Void, Never>?
  @ObservationIgnored private var sleeper: Task<Void, Never>?

  /// Reads the status and the proposals for as long as the app runs, whatever the window shows,
  /// over the session's one connection: the extension has no event stream yet. One read at a
  /// time, at the waits `PollingSchedule` gives; `afterEachRead` runs after each.
  ///
  /// The status is read only once the proposals were: `refresh()` counts each failed check
  /// towards `ConnectionRetry` giving up, which is the retry's own business, while a failed read
  /// of the proposals (`noteConnection()`) leaves it alone.
  func startWatching(afterEachRead: @escaping @MainActor () -> Void) {
    guard watcher == nil else { return }
    watcher = Task { [weak self] in
      while !Task.isCancelled, let self {
        await refreshProposals()
        if connection.isConnected {
          await refreshAgentAllows()
          await refresh()
        }
        afterEachRead()
        guard let wait = schedule.next(after: connection) else { return }
        let sleeper = Task { _ = try? await Task.sleep(for: wait) }
        self.sleeper = sleeper
        await sleeper.value
      }
    }
  }

  /// A person looked, such as by opening the window: reads now instead of at the next wait.
  func lookNow() {
    schedule.reset()
    sleeper?.cancel()
  }
}
