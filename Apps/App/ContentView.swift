import AppKit
import AppLogic
import SwiftUI
import UniformTypeIdentifiers

/// The app's one window: a source-list sidebar (Overview, Activity, Rules, Requests, and Setup
/// while setup is not complete) and, beside it, the waiting proposals while any wait above the
/// page the row names. The filter's state, the connection and the quieter actions are in the
/// toolbar.
struct ContentView: View {
  let controller: FilterController
  let flows: RecentFlowsModel
  let policy: PolicyModel
  @Bindable var router: WindowRouter
  @State private var confirmsUninstall = false
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    let setup = controller.progress
    let glance = ProposalGlance(policy.board)
    let selection = Binding<SidebarItem?>(
      get: { router.item.shown(setup: setup) },
      set: { if let item = $0 { router.item = item } })
    NavigationSplitView {
      List(SidebarItem.rows(setup: setup), id: \.self, selection: selection) { item in
        Label(item.title, systemImage: item.symbol)
          .badge(item.badge(glance) ?? 0)
      }
      .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 260)
    } detail: {
      VStack(spacing: 0) {
        if policy.status.map(StatusSummary.init)?.isDegraded == true {
          Label(
            "The extension could not read its saved policy and refuses every change; see Overview.",
            systemImage: "exclamationmark.triangle.fill"
          )
          .symbolRenderingMode(.multicolor)
          .font(.callout)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding([.horizontal, .top], 20)
          .padding(.bottom, 12)
        }
        WaitingProposalsSection(policy: policy, router: router)
          .padding([.horizontal, .top], 20)
          .padding(.bottom, 12)
        page(router.item.shown(setup: setup))
          .padding([.horizontal, .bottom], 20)
      }
      .navigationTitle(router.item.shown(setup: setup).title)
    }
    .toolbar {
      ToolbarItemGroup(placement: .primaryAction) {
        HeaderPillView(text: HeaderPill(setup).text)
        ConnectionPill(state: policy.connection, words: policy.connectionWords)
        Menu {
          Button("Install Filter") { controller.install() }
            .disabled(!controller.location.canActivate)
          Button("Remove Filter") { controller.removeFilter() }
          Divider()
          Button("Uninstall Tiny Bouncer…") { confirmsUninstall = true }
            .disabled(controller.uninstalling.isRunning)
        } label: {
          Label("Actions", systemImage: "ellipsis.circle")
        }
        .menuIndicator(.hidden)
        .help("Install, remove or uninstall")
      }
    }
    .frame(minWidth: 780, minHeight: 560)
    .onAppear {
      router.windowOpened()
      router.openWindow = { openWindow(id: "main") }
      policy.lookNow()
    }
    // The connection is checked again when setup can have brought the extension up, when the
    // app becomes active, and on a backoff while it should answer and the app can be seen.
    .onChange(of: policy.connection, initial: true) { _, connection in
      flows.connectionChanged(to: connection)
    }
    .onChange(of: controller.progress, initial: true) { _, progress in
      policy.setupChanged(to: progress)
      router.proposalsRead(waiting: policy.board?.pending.count, setup: progress)
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    {
      _ in
      policy.windowBecameActive()
      controller.becameActive()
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

  @ViewBuilder
  private func page(_ item: SidebarItem) -> some View {
    switch item {
    case .setup: SetupView(controller: controller, policy: policy, flows: flows)
    case .overview: StatusView(policy: policy)
    case .activity: RecentFlowsView(flows: flows, policy: policy)
    case .rules: RulesView(policy: policy)
    case .requests: ProposalsView(policy: policy, router: router)
    }
  }
}

/// A short state in a capsule.
private struct HeaderPillView: View {
  let text: String

  var body: some View {
    Text(text)
      .font(.callout)
      .padding(.horizontal, 8)
      .padding(.vertical, 2)
      .background(.quaternary, in: Capsule())
  }
}

/// The connection to the extension in a capsule; its detail is on Status.
private struct ConnectionPill: View {
  let state: ConnectionState
  let words: ConnectionWords

  var body: some View {
    Label(words.headline, systemImage: ConnectionLine.symbol(state: state, words: words))
      .font(.callout)
      .foregroundStyle(state.isConnected ? .secondary : .primary)
      .help(words.detail ?? "")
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

  private var symbol: String { Self.symbol(state: state, words: words) }

  static func symbol(state: ConnectionState, words: ConnectionWords) -> String {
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
  let policy: PolicyModel
  let flows: RecentFlowsModel

  var body: some View {
    let progress = controller.progress
    VStack(spacing: 0) {
      Form {
        Section {
          Text(progress.headline)
            .font(.headline)
          Text(DevelopmentNote(stage: flows.stage, connection: policy.connection).sentence)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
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
    if StaleDoor.applies(
      policy.connection, setup: controller.progress, gaveUp: policy.retry.hasGivenUp)
    {
      lines.append(StaleDoor.headline + ". " + StaleDoor.detail)
    }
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

/// The extension's recent flows, read only; fetched when Refresh is clicked. A filter bar narrows
/// the table, and the inspector on the right shows the selected flow. Decisions are in `AppLogic`.
struct RecentFlowsView: View {
  let flows: RecentFlowsModel
  let policy: PolicyModel
  @State private var search = ""
  @State private var selection: FlowColumns.ID?
  @State private var sortOrder = [KeyPathComparator(\FlowColumns.time, order: .reverse)]

  var body: some View {
    let visible = FlowFilter.visible(
      flows.rows, filter: FlowFilter(parsing: search), hidden: flows.hidden
    ).sorted(using: sortOrder)
    let selected = visible.first { $0.id == selection }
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
      HStack {
        TextField(
          "Filter: text, app:, host:, port:, verdict:", text: $search
        )
        .textFieldStyle(.roundedBorder)
        if !flows.hidden.programs.isEmpty {
          Button("Show \(flows.hidden.programs.count) hidden") { flows.showHidden() }
        }
      }
      Table(visible, selection: $selection, sortOrder: $sortOrder) {
        TableColumn("Time", value: \.time) { row in
          Text(row.time, format: .dateTime.hour().minute().second())
            .monospacedDigit()
        }
        .width(min: 70, ideal: 80, max: 100)
        TableColumn("App", value: \.appName) { row in
          HStack(spacing: 6) {
            AppIcon(path: row.iconPath)
            Text(row.appName).lineLimit(1).truncationMode(.middle)
          }
        }
        .width(min: 140, ideal: 200)
        TableColumn("Destination", value: \.destination) { row in
          Text(row.destination).lineLimit(1).truncationMode(.middle)
        }
        .width(min: 120, ideal: 200)
        TableColumn("Port/Proto", value: \.connection)
          .width(min: 110, ideal: 130)
        TableColumn("Verdict", value: \.verdict) { row in
          VerdictBadgeView(badge: row.badge)
        }
        .width(min: 80, ideal: 100, max: 120)
        TableColumn("Rule", value: \.rule)
          .width(min: 80, ideal: 100)
      }
      .contextMenu(forSelectionType: FlowColumns.ID.self) { ids in
        if let row = visible.first(where: { ids.contains($0.id) }) {
          Button("Hide \(row.program)") { flows.hide(row) }
        }
      }
      Text(
        "Hostnames, addresses and paths are kept in the extension's memory only, until it stops."
      )
      .font(.footnote)
      .foregroundStyle(.secondary)
    }
    .padding(.top, 8)
    .inspector(
      isPresented: Binding(
        get: { selected != nil }, set: { if !$0 { selection = nil } })
    ) {
      if let selected {
        FlowInspector(row: selected, policy: policy, hide: { flows.hide(selected) })
          .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
      }
    }
  }
}

/// A small capsule with the verdict in words; the look follows `VerdictBadge.look`.
private struct VerdictBadgeView: View {
  let badge: VerdictBadge

  var body: some View {
    Text(badge.label)
      .font(.caption)
      .padding(.horizontal, 8)
      .padding(.vertical, 2)
      .foregroundStyle(foreground)
      .background(fill, in: Capsule())
      .overlay {
        if badge.look == .redOutline {
          Capsule().strokeBorder(.red, style: StrokeStyle(lineWidth: 1, dash: [3, 2]))
        }
      }
  }

  private var foreground: Color {
    switch badge.look {
    case .neutral: .secondary
    case .red: .white
    case .orange: .black
    case .redOutline: .red
    }
  }

  private var fill: Color {
    switch badge.look {
    case .neutral: Color.secondary.opacity(0.15)
    case .red: .red
    case .orange: .orange
    case .redOutline: .clear
    }
  }
}

/// The selected flow's details; the text comes escaped from `FlowDetail`.
private struct FlowInspector: View {
  let row: FlowColumns
  let policy: PolicyModel
  let hide: () -> Void
  @State private var explanation: FlowExplain.Outcome?
  @State private var isExplaining = false

  var body: some View {
    Form {
      Section {
        Text(row.time, format: .dateTime.year().month().day().hour().minute().second())
          .monospacedDigit()
        ForEach(FlowDetail(row).fields) { field in
          LabeledContent(field.label) {
            Text(field.value).multilineTextAlignment(.trailing)
          }
        }
      }
      Section {
        Button("Explain") {
          isExplaining = true
          Task {
            explanation = await policy.session.explain(row.record)
            isExplaining = false
          }
        }
        .disabled(isExplaining)
        if let explanation {
          VStack(alignment: .leading, spacing: 4) {
            ForEach(explanation.lines, id: \.self) { line in Text(line) }
          }
          .foregroundStyle(explanation.succeeded ? .primary : .secondary)
        }
        Button("Hide this app for now", action: hide)
      }
    }
    .formStyle(.grouped)
    .textSelection(.enabled)
    // A new selection is a new question.
    .onChange(of: row.id) { explanation = nil }
  }
}

/// The app's icon, read from the path the extension reported; a generic icon when there is none.
/// The shell only asks the system for the picture; the path is never shown.
private struct AppIcon: View {
  let path: String?

  var body: some View {
    Image(
      nsImage: path.map { NSWorkspace.shared.icon(forFile: $0) }
        ?? NSWorkspace.shared.icon(for: .applicationBundle)
    )
    .resizable()
    .frame(width: 16, height: 16)
  }
}
