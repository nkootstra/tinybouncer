import AppKit
import AppLogic
import ControlAPI
import SwiftUI

/// The menu-bar item: the app's template icon, full strength while filtering and faint
/// otherwise, and the number of proposals and connection alerts waiting beside it.
struct MenuBarLabel: View {
  let controller: FilterController
  let policy: PolicyModel
  let alerts: AlertModel
  let router: WindowRouter
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    let status = policy.menuBarStatus(filter: controller.filterState)
    let waiting = ProposalGlance(policy.board).count
    let count = alerts.queue.menuBarCount.flatMap(Int.init) ?? 0
    HStack(spacing: 3) {
      Image(nsImage: status.isFiltering ? MenuBarIcon.full : MenuBarIcon.faint)
      if waiting + count > 0 {
        Text(String(waiting + count)).monospacedDigit()
      }
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(
      status.accessibilityLabel(waiting: waiting) + alerts.queue.accessibilitySuffix
    )
    // The item lives as long as the app, so it can open the window for a notification too.
    .onAppear { router.openWindow = { openWindow(id: "main") } }
  }
}

extension PolicyModel {
  /// The state at a glance, connecting while `connectionWords` says the app is still trying.
  func menuBarStatus(filter: SetupProgress.Filter) -> MenuBarStatus {
    MenuBarStatus(
      filter: filter, connection: connectionWords.isConnecting ? .checking : connection,
      status: status)
  }
}

/// The `MenuBarIcon` template from the asset catalog, as is and faint.
enum MenuBarIcon {
  static let full = NSImage(named: "MenuBarIcon") ?? NSImage()
  static let faint: NSImage = {
    let image = NSImage(size: full.size, flipped: false) { rect in
      full.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 0.4)
      return true
    }
    image.isTemplate = true
    return image
  }()
}

/// The menu-bar item's popover, top to bottom: the name and the state at a glance, the filter
/// waiting to be kept, the waiting proposals in short, the mode and the filter, agent access, the
/// counters, and Open and Quit.
///
/// Approve… here opens the proposal in the window, where it is approved with Touch ID or the
/// password: whether macOS shows that prompt reliably over a menu-bar popover has not been tried.
struct MenuBarPopover: View {
  let controller: FilterController
  let policy: PolicyModel
  let flows: RecentFlowsModel
  let router: WindowRouter
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    let glance = ProposalGlance(policy.board)
    VStack(alignment: .leading, spacing: 12) {
      header
      if case .counting = controller.confirmation {
        HStack {
          Label("The filter waits to be kept.", systemImage: "timer")
          Spacer()
          Button("Keep Filter") { controller.keep() }
            .accessibilityHint("Keeps the filter on; it is removed by itself unless it is kept.")
        }
      }
      if let headline = glance.headline {
        Divider()
        proposals(glance, headline: headline)
      }
      if !policy.agentAllows.isEmpty {
        Divider()
        AgentAllowsSection(policy: policy)
      }
      if let status = policy.status {
        Divider()
        ModeControl(policy: policy, status: status)
        FilterRow(policy: policy, status: status)
        if let outcome = policy.changeOutcome {
          DecisionLine(outcome: outcome)
        }
        Divider()
        AgentAccessToggle(policy: policy, state: AgentAccessState(status))
        NarrowAllowToggle(policy: policy, state: NarrowAllowState(status))
        MCPConfigButton()
        if let outcome = policy.agentAccessOutcome {
          DecisionLine(outcome: outcome)
        }
        if let outcome = policy.narrowAllowOutcome {
          DecisionLine(outcome: outcome)
        }
      }
      let tally = FlowTally(counters: flows.latestCounters, rules: policy.ruleCount)
      if !tally.items.isEmpty {
        Divider()
        TallyRow(tally: tally)
      }
      Divider()
      HStack {
        Button("Open Tiny Bouncer") { router.present() }
        Spacer()
        Button("Quit") { NSApp.terminate(nil) }
          .accessibilityHint("Quits the app; the filter stays on once it is kept.")
      }
    }
    .padding(14)
    .frame(width: 380)
    .onAppear {
      router.openWindow = { openWindow(id: "main") }
      policy.lookNow()
      flows.refresh()
      Task { await policy.refreshRules() }
    }
  }

  private var header: some View {
    let status = policy.menuBarStatus(filter: controller.filterState)
    return HStack(spacing: 10) {
      Image(nsImage: NSApplication.shared.applicationIconImage)
        .resizable()
        .frame(width: 32, height: 32)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 3) {
        Text("Tiny Bouncer").font(.headline)
        StatusPill(status: status)
      }
      Spacer()
    }
  }

  @ViewBuilder
  private func proposals(_ glance: ProposalGlance, headline: String) -> some View {
    Label {
      Text(headline).font(.headline)
    } icon: {
      Image(systemName: "exclamationmark.bubble.fill").foregroundStyle(.orange)
    }
    ScrollView {
      VStack(alignment: .leading, spacing: 10) {
        ForEach(glance.all) { brief in
          ProposalBriefView(brief: brief, policy: policy, approveOpensWindow: true) {
            router.present(.proposals, focus: brief.id)
          }
          .padding(10)
          .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
        }
      }
    }
    .frame(maxHeight: 340)
    .fixedSize(horizontal: false, vertical: glance.count == 1)
    if let decision = policy.lastDecision {
      DecisionLine(outcome: decision)
    }
  }
}

/// The narrow allows agents made without asking, each with how long it still lasts and Undo, which
/// removes the rule at once with no Touch ID, since removing an allow only takes traffic away.
struct AgentAllowsSection: View {
  let policy: PolicyModel

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Label {
        Text("Agents allowed without asking").font(.headline)
      } icon: {
        Image(systemName: "bolt.shield").foregroundStyle(.orange)
      }
      // Re-read every few seconds by the poll; the clock keeps the minutes left moving between.
      TimelineView(.periodic(from: .now, by: 30)) { timeline in
        VStack(alignment: .leading, spacing: 8) {
          ForEach(policy.agentAllows) { allow in
            HStack(alignment: .firstTextBaseline) {
              VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: allow.sentence)
                  .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: "\(allow.remaining(at: timeline.date)); asked by \(allow.requester)")
                  .font(.callout)
                  .foregroundStyle(.secondary)
              }
              Spacer()
              Button("Undo") { Task { await policy.undo(allow) } }
                .disabled(policy.undoing != nil)
                .accessibilityHint("Removes this allow now. It needs no Touch ID.")
            }
            .padding(8)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
          }
        }
      }
      if let outcome = policy.undoOutcome {
        DecisionLine(outcome: outcome)
      }
    }
  }
}

/// The service's modes as a segmented control, and one line on what the one in force does. A
/// change goes through `PolicyModel.make`: Touch ID or the password first unless the service says
/// it tightens. The control shows what the service last reported, never what was clicked.
struct ModeControl: View {
  let policy: PolicyModel
  let status: FirewallStatus

  var body: some View {
    if case .known(let mode) = status.mode {
      VStack(alignment: .leading, spacing: 4) {
        Picker(
          "Mode",
          selection: Binding(
            get: { mode },
            set: { new in Task { await policy.make(.setMode(new)) } })
        ) {
          ForEach(ModeWords.all, id: \.self) { mode in
            Text(ModeWords.title(mode)).tag(mode)
          }
        }
        .pickerStyle(.segmented)
        .disabled(policy.isChanging || status.storeIssue != nil)
        .accessibilityHint(
          "A mode that may let more traffic through asks for Touch ID or your password first.")
        Text(ModeWords.line(mode))
          .font(.callout)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    } else {
      Text("The extension reported a mode this app does not know.")
        .foregroundStyle(.secondary)
    }
  }
}

/// Whether the filter runs or is paused, with Pause, for a few set lengths and after Touch ID or
/// the password, since a pause allows every connection, and Resume, which asks nothing.
struct FilterRow: View {
  let policy: PolicyModel
  let status: FirewallStatus

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack {
        Label {
          if let until = FilterWords.pausedUntil(status.filter) {
            Text("Filter paused until \(until, format: .dateTime.hour().minute())")
          } else {
            Text("Filter: \(FilterWords.state(status.filter))")
          }
        } icon: {
          Image(
            systemName: FilterWords.pausedUntil(status.filter) == nil ? "shield" : "pause.circle")
        }
        Spacer()
        if FilterWords.pausedUntil(status.filter) != nil {
          Button("Resume") { Task { await policy.make(.resume) } }
            .disabled(policy.isChanging)
            .accessibilityHint("Ends the pause now.")
        } else {
          Menu("Pause") {
            ForEach(PersonChange.pauseChoices, id: \.self) { minutes in
              Button("For \(FilterWords.minutes(minutes))…") {
                Task { await policy.make(.pause(minutes: minutes)) }
              }
            }
          }
          .fixedSize()
          .disabled(policy.isChanging || !FilterWords.canPause(status.filter))
          .accessibilityHint("Asks for Touch ID or your password, then allows every connection.")
        }
      }
      Text(FilterWords.notEnforced)
        .font(.footnote)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
  }
}

/// Copies the MCP server entry for the `tinybouncer-mcp` in this copy of the app, found from
/// where the app runs (`MCPConfig`), and says so for a moment.
struct MCPConfigButton: View {
  @State private var copied = false
  private let server = MCPConfig.serverPath(appBundlePath: Bundle.main.bundleURL.path)

  var body: some View {
    let available = FileManager.default.isExecutableFile(atPath: server)
    HStack {
      if copied {
        Label("Copied. Paste it into the agent's MCP configuration.", systemImage: "checkmark")
          .font(.callout)
          .foregroundStyle(.secondary)
      }
      Spacer()
      Button("Copy MCP Config") {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(MCPConfig.json(serverPath: server), forType: .string)
        copied = true
        AccessibilityNotification.Announcement("Copied the MCP server entry").post()
        Task {
          try? await Task.sleep(for: .seconds(3))
          copied = false
        }
      }
      .disabled(!available)
      .help(
        available
          ? "Copies an MCP server entry for the tinybouncer-mcp in this app, as JSON."
          : "This copy of the app has no tinybouncer-mcp.")
    }
  }
}

/// The counters side by side: connections allowed and dropped since the extension started, and
/// the rules it holds.
struct TallyRow: View {
  let tally: FlowTally

  var body: some View {
    VStack(spacing: 4) {
      HStack(spacing: 0) {
        ForEach(tally.items, id: \.label) { item in
          VStack(spacing: 1) {
            Text(item.compact)
              .font(.title3.weight(.semibold))
              .monospacedDigit()
            Text(item.label)
              .font(.caption)
              .foregroundStyle(.secondary)
          }
          .frame(maxWidth: .infinity)
          .accessibilityElement(children: .ignore)
          .accessibilityLabel("\(item.label): \(item.exact)")
          .help("\(item.label): \(item.exact)")
        }
      }
      .help("Connections since the extension started, and the rules it holds")
      if let period = tally.period {
        Text("Allowed and dropped \(period)")
          .font(.caption2)
          .foregroundStyle(.secondary)
      }
    }
  }
}

/// The state at a glance in a capsule, coloured by its tone.
struct StatusPill: View {
  let status: MenuBarStatus

  var body: some View {
    Text(status.words)
      .font(.caption.weight(.medium))
      .padding(.horizontal, 8)
      .padding(.vertical, 2)
      .foregroundStyle(color)
      .background(color.opacity(0.15), in: Capsule())
  }

  private var color: Color {
    switch status.tone {
    case .good: .green
    case .attention: .orange
    case .neutral: .secondary
    }
  }
}
