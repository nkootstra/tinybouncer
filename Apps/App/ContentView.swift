import AppKit
import AppLogic
import SwiftUI

/// The app's one window: the name, the setup state and the connection to the extension at the
/// top, the waiting proposals under it while any wait, then Setup (the steps, one primary action,
/// and the messages), Status, Proposals, Rules and Recent flows in their own tabs.
struct ContentView: View {
  let controller: FilterController
  let flows: RecentFlowsModel
  let policy: PolicyModel
  @Bindable var router: WindowRouter
  @State private var confirmsUninstall = false
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    VStack(spacing: 0) {
      HeaderView(controller: controller, policy: policy) { confirmsUninstall = true }
        .padding([.horizontal, .top], 20)
        .padding(.bottom, 12)
      WaitingProposalsSection(policy: policy, router: router)
        .padding([.horizontal, .bottom], 20)
      TabView(selection: $router.tab) {
        SetupView(controller: controller)
          .tabItem { Label("Setup", systemImage: "checklist") }
          .tag(WindowTab.setup)
        StatusView(policy: policy)
          .tabItem { Label("Status", systemImage: "gauge.with.dots.needle.33percent") }
          .tag(WindowTab.status)
        ProposalsView(policy: policy, router: router)
          .tabItem { Label(ProposalGlance(policy.board).tabTitle, systemImage: "tray.full") }
          .tag(WindowTab.proposals)
        RulesView(policy: policy)
          .tabItem { Label("Rules", systemImage: "list.bullet") }
          .tag(WindowTab.rules)
        RecentFlowsView(flows: flows)
          .tabItem { Label("Recent Flows", systemImage: "list.bullet.rectangle") }
          .tag(WindowTab.recentFlows)
      }
      .padding([.horizontal, .bottom], 20)
    }
    .frame(minWidth: 680, minHeight: 560)
    .onAppear {
      router.windowOpened()
      router.openWindow = { openWindow(id: "main") }
      policy.lookNow()
    }
    // The connection is checked again when setup can have brought the extension up, when the
    // app becomes active, and on a backoff while it should answer and the app can be seen.
    .onChange(of: controller.progress, initial: true) { _, progress in
      policy.setupChanged(to: progress)
      router.proposalsRead(waiting: policy.board?.pending.count, setup: progress)
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    {
      _ in policy.windowBecameActive()
    }
    .onReceive(
      NotificationCenter.default.publisher(for: NSApplication.didChangeOcclusionStateNotification)
    ) { _ in
      policy.windowVisibilityChanged(visible: NSApp.occlusionState.contains(.visible))
    }
    .confirmationDialog("Uninstall Tiny Bouncer?", isPresented: $confirmsUninstall) {
      Button("Uninstall", role: .destructive) { controller.uninstall() }
    } message: {
      Text(
        "This removes the filter, so the network is unfiltered at once, and then the system"
          + " extension. Afterwards you can move the app to the Trash.")
    }
  }
}

/// The app's icon and name, the state in one line, the development note, the connection to the
/// extension, and the quieter actions in a menu.
private struct HeaderView: View {
  let controller: FilterController
  let policy: PolicyModel
  let uninstall: () -> Void

  var body: some View {
    HStack(alignment: .center, spacing: 14) {
      Image(nsImage: NSApplication.shared.applicationIconImage)
        .resizable()
        .frame(width: 56, height: 56)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 2) {
        Text("Tiny Bouncer")
          .font(.title2.weight(.semibold))
        Text(controller.progress.headline)
          .font(.headline)
          .foregroundStyle(.secondary)
        Text(
          "Development build: the filter drops only example.com and its subdomains; the rules it"
            + " holds are not enforced yet."
        )
        .font(.callout)
        .foregroundStyle(.tertiary)
        ConnectionLine(state: policy.connection, words: policy.connectionWords)
        if policy.status.map(StatusSummary.init)?.isDegraded == true {
          Label(
            "The extension could not read its saved policy and refuses every change; see Status.",
            systemImage: "exclamationmark.triangle.fill"
          )
          .symbolRenderingMode(.multicolor)
          .font(.callout)
        }
      }
      .accessibilityElement(children: .combine)
      Spacer(minLength: 12)
      Menu {
        Button("Install Filter") { controller.install() }
          .disabled(!controller.location.canActivate)
        Button("Remove Filter") { controller.removeFilter() }
        Divider()
        Button("Uninstall Tiny Bouncer…", action: uninstall)
          .disabled(controller.uninstalling.isRunning)
      } label: {
        Label("Actions", systemImage: "ellipsis.circle")
      }
      .menuStyle(.borderlessButton)
      .fixedSize()
      .help("Install, remove or uninstall")
    }
  }
}

/// Whether the app reaches the extension's Control API, in a few words with a symbol, and what it
/// means when it does not.
struct ConnectionLine: View {
  let state: ConnectionState
  let words: ConnectionWords

  var body: some View {
    VStack(alignment: .leading, spacing: 2) {
      Label(words.headline, systemImage: symbol)
        .font(.callout)
        .foregroundStyle(state.isConnected ? .secondary : .primary)
      if let detail = words.detail {
        Text(detail)
          .font(.footnote)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var symbol: String {
    if words.isConnecting { return "ellipsis.circle" }
    return switch state {
    case .checking: "ellipsis.circle"
    case .connected: "checkmark.circle"
    case .notThisBuild, .otherRelease: "exclamationmark.triangle"
    case .notReached: "bolt.horizontal.circle"
    case .refused: "hand.raised"
    }
  }
}

/// The steps as the centre piece, each with its guidance and errors under it, the one next action
/// at the bottom, and other messages apart.
private struct SetupView: View {
  let controller: FilterController

  var body: some View {
    let progress = controller.progress
    VStack(spacing: 0) {
      Form {
        if !controller.location.canActivate {
          Section {
            Label(AppLocation.elsewhereSentence, systemImage: "exclamationmark.triangle.fill")
              .symbolRenderingMode(.multicolor)
          }
        }
        Section("Steps") {
          ForEach(Array(progress.steps.enumerated()), id: \.offset) { index, step in
            StepRow(step: step, errors: errors(under: index), secondsLeft: secondsLeft(index))
          }
        }
        if !messages.isEmpty {
          Section("Messages") {
            ForEach(messages, id: \.self) { message in
              Text(message)
            }
          }
        }
      }
      .formStyle(.grouped)
      .textSelection(.enabled)

      Divider()
      HStack {
        Spacer()
        if let action = progress.nextAction(
          canActivate: controller.location.canActivate,
          uninstalling: controller.uninstalling.isRunning)
        {
          Button(action.title) { perform(action) }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
        }
      }
      .padding(.horizontal, 16)
      .padding(.vertical, 12)
    }
  }

  private func errors(under index: Int) -> [String] {
    controller.errors.entries
      .filter { SetupProgress.stepIndex(for: $0.step) == index }
      .map(\.message)
  }

  /// The seconds left on the countdown, shown under the last step while it runs.
  private func secondsLeft(_ index: Int) -> Int? {
    index == controller.progress.steps.count - 1 ? controller.secondsLeft : nil
  }

  /// The lines that belong to no single step.
  private var messages: [String] {
    var lines: [String] = []
    if let check = controller.networkCheck.sentence { lines.append(check) }
    if controller.filterState == .on && !controller.awaitsConfirmation {
      lines.append(
        "The filter stays on, also when this app is closed, until you remove it from the Actions"
          + " menu.")
    }
    if let uninstall = controller.uninstalling.sentence { lines.append(uninstall) }
    if let result = controller.lastResult { lines.append(result) }
    return lines
  }

  private func perform(_ action: SetupProgress.NextAction) {
    switch action {
    case .showInFinder: controller.showInFinder()
    case .install: controller.install()
    case .openSettings: controller.openApprovalSettings()
    case .tryAgain: controller.tryAgain()
    case .keepFilter: controller.keep()
    }
  }
}

/// One step: its status symbol, title, guidance, and any error that belongs to it.
private struct StepRow: View {
  let step: SetupProgress.Step
  let errors: [String]
  let secondsLeft: Int?

  var body: some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Image(systemName: symbol)
        .foregroundStyle(color)
        .imageScale(.large)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 4) {
        Text(step.title)
          .fontWeight(step.status == .current ? .semibold : .regular)
        if let detail = step.detail {
          Text(detail)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        if let secondsLeft {
          Text(
            "Removed in \(secondsLeft) seconds unless it is kept. If other sites still load, click"
              + " Keep Filter."
          )
          .font(.callout)
          .monospacedDigit()
        }
        ForEach(errors, id: \.self) { error in
          Label(error, systemImage: "exclamationmark.triangle.fill")
            .font(.callout)
            .foregroundStyle(.red)
            .fixedSize(horizontal: false, vertical: true)
        }
      }
    }
    .padding(.vertical, 2)
    // The title, guidance, countdown and errors are read as the label; the status as the value,
    // since the symbol that shows it is hidden from VoiceOver.
    .accessibilityElement(children: .combine)
    .accessibilityValue(statusWord)
  }

  private var symbol: String {
    switch step.status {
    case .pending: "circle"
    case .current: "arrow.right.circle.fill"
    case .done: "checkmark.circle.fill"
    case .failed: "xmark.circle.fill"
    }
  }

  private var color: Color {
    switch step.status {
    case .pending: .secondary
    case .current: .accentColor
    case .done: .green
    case .failed: .red
    }
  }

  private var statusWord: String {
    switch step.status {
    case .pending: "not yet"
    case .current: "in progress"
    case .done: "done"
    case .failed: "failed"
    }
  }
}

/// The extension's recent flows, newest first, read only; fetched when Refresh is clicked.
struct RecentFlowsView: View {
  let flows: RecentFlowsModel

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(alignment: .firstTextBaseline) {
        VStack(alignment: .leading, spacing: 2) {
          ForEach(flows.counters, id: \.self) { line in
            Text(line).font(.callout.monospaced())
          }
          if let message = flows.message {
            Text(message)
              .foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
        .textSelection(.enabled)
        Spacer()
        Button {
          flows.refresh()
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
        .disabled(flows.isRefreshing)
      }
      Table(flows.rows) {
        TableColumn("Time") { row in
          Text(row.time, format: .dateTime.hour().minute().second())
            .monospacedDigit()
        }
        .width(min: 70, ideal: 80, max: 100)
        TableColumn("Program", value: \.program)
          .width(min: 160, ideal: 260)
        TableColumn("Hostname", value: \.hostname)
          .width(min: 70, ideal: 80, max: 100)
        TableColumn("Connection", value: \.connection)
          .width(min: 110, ideal: 130)
        TableColumn("Verdict", value: \.verdict)
          .width(min: 60, ideal: 70, max: 90)
      }
      Text("The extension keeps no hostnames; Hostname says whether the system gave one.")
        .font(.footnote)
        .foregroundStyle(.secondary)
    }
    .padding(.top, 8)
  }
}
