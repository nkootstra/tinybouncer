import AppKit
import AppLogic
import ControlAPI
import SwiftUI

/// The menu-bar item: the app's template icon, full strength while filtering and faint
/// otherwise, and the number of proposals waiting beside it.
struct MenuBarLabel: View {
  let controller: FilterController
  let policy: PolicyModel
  let router: WindowRouter
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    let status = policy.menuBarStatus(filter: controller.filterState)
    let waiting = ProposalGlance(policy.board).count
    HStack(spacing: 3) {
      Image(nsImage: status.isFiltering ? MenuBarIcon.full : MenuBarIcon.faint)
      if waiting > 0 {
        Text(String(waiting)).monospacedDigit()
      }
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(status.accessibilityLabel(waiting: waiting))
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
/// waiting to be kept, the waiting proposals in short, the mode, agent access, and Open and Quit.
///
/// Approve… here opens the proposal in the window, where it is approved with Touch ID or the
/// password: whether macOS shows that prompt reliably over a menu-bar popover has not been tried.
struct MenuBarPopover: View {
  let controller: FilterController
  let policy: PolicyModel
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
      if let status = policy.status {
        Divider()
        ModeControl(policy: policy, status: status)
        if let outcome = policy.changeOutcome {
          DecisionLine(outcome: outcome)
        }
        Divider()
        AgentAccessToggle(policy: policy, state: AgentAccessState(status))
        if let outcome = policy.agentAccessOutcome {
          DecisionLine(outcome: outcome)
        }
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
