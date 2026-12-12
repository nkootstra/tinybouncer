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
  // What the person did in the setup assistant, kept between runs.
  @AppStorage("setup.welcomeSeen") private var welcomeSeen = false
  @AppStorage("setup.modeChosen") private var modeChosen = false
  @AppStorage("setup.agentDone") private var agentDone = false
  @Environment(\.openWindow) private var openWindow

  var body: some View {
    let setup = controller.progress
    let local = SetupAssistant.Local(
      welcomeSeen: welcomeSeen, modeChosen: modeChosen, agentDone: agentDone)
    let showingSetup =
      SetupAssistant(
        progress: setup, local: local, canActivate: controller.location.canActivate,
        uninstalling: controller.uninstalling.isRunning) != nil
    let glance = ProposalGlance(policy.board)
    let selection = Binding<SidebarItem?>(
      get: { router.item.shown(showingSetup: showingSetup) },
      set: { if let item = $0 { router.item = item } })
    NavigationSplitView {
      List(SidebarItem.rows(showingSetup: showingSetup), id: \.self, selection: selection) { item in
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
        page(
          router.item.shown(showingSetup: showingSetup), local: local, showingSetup: showingSetup
        )
        .padding([.horizontal, .bottom], 20)
      }
      .navigationTitle(router.item.shown(showingSetup: showingSetup).title)
    }
    .toolbar {
      ToolbarItemGroup(placement: .primaryAction) {
        HeaderPillView(pill: HeaderPill(setup))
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
    .overlay {
      if router.paletteOpen {
        let context = CommandPalette.Context(
          status: policy.status, showingSetup: showingSetup,
          canInstall: controller.location.canActivate,
          uninstalling: controller.uninstalling.isRunning, mcpAvailable: MCPCopy.available)
        PaletteView(palette: CommandPalette(context)) { action in
          router.paletteOpen = false
          run(action)
        } close: {
          router.paletteOpen = false
        }
      }
    }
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

  /// Maps a palette action onto what the window already does for it: the sidebar, the same
  /// `PolicyModel` calls the Overview and menu-bar controls make (Touch ID where they ask), the
  /// toolbar's actions, and the copy of the MCP entry.
  private func run(_ action: PaletteAction) {
    switch action {
    case .go(let item): router.show(item)
    case .pause(let minutes): Task { await policy.make(.pause(minutes: minutes)) }
    case .resume: Task { await policy.make(.resume) }
    case .setMode(let mode): Task { await policy.make(.setMode(mode)) }
    case .setAgentAccess(let on): Task { await policy.setAgentAccess(on: on) }
    case .setNarrowAllow(let on): Task { await policy.setNarrowAllow(on: on) }
    case .copyMCPSetup: MCPCopy.copy()
    case .showActivity(let search):
      router.activitySearch = search
      router.show(.activity)
    case .installFilter: controller.install()
    case .removeFilter: controller.removeFilter()
    case .uninstall: confirmsUninstall = true
    }
  }

  @ViewBuilder
  private func page(_ item: SidebarItem, local: SetupAssistant.Local, showingSetup: Bool)
    -> some View
  {
    switch item {
    case .setup:
      SetupView(controller: controller, policy: policy, flows: flows, local: local) {
        welcomeSeen = $0.welcomeSeen
        modeChosen = $0.modeChosen
        agentDone = $0.agentDone
      }
    case .overview: StatusView(policy: policy, router: router, showingSetup: showingSetup)
    case .activity:
      RecentFlowsView(flows: flows, policy: policy, search: $router.activitySearch)
    case .rules: RulesView(policy: policy, router: router)
    case .requests: ProposalsView(policy: policy, router: router)
    }
  }
}

extension WindowRouter {
  /// Does what an empty page's button names when that is going to a page or copying the MCP
  /// setup; returns false for the actions only the page itself can do.
  func perform(_ action: EmptyState.Action) -> Bool {
    switch action {
    case .openActivity: show(.activity)
    case .openOverview: show(.overview)
    case .openSetup: show(.setup)
    case .copyMCPSetup: MCPCopy.copy()
    case .clearFilter, .showHidden, .refresh: return false
    }
    return true
  }
}

/// An empty page (`EmptyState`) as the system's unavailable-content view, each action a button.
struct EmptyStateView: View {
  let state: EmptyState
  let perform: (EmptyState.Action) -> Void

  var body: some View {
    ContentUnavailableView {
      Label(state.title, systemImage: state.symbol)
    } description: {
      if let date = state.date {
        Text("\(state.sentence) \(date.formatted(date: .abbreviated, time: .shortened)).")
      } else {
        Text(state.sentence)
      }
    } actions: {
      ForEach(state.actions, id: \.self) { action in
        Button(action.title) { perform(action) }
      }
    }
  }
}

/// A short state in a capsule.
private struct HeaderPillView: View {
  let pill: HeaderPill

  var body: some View {
    Text(pill.text)
      .help(pill.hint ?? "")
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

/// One screen of the setup assistant at a time (`SetupAssistant`): a heading, a sentence or two,
/// the errors that belong to it, one prominent button and at most one quiet one. Which screen
/// shows is the assistant's decision from the system's state; this view only draws it and maps each
/// button onto the call it names.
private struct SetupView: View {
  let controller: FilterController
  let policy: PolicyModel
  let flows: RecentFlowsModel
  let local: SetupAssistant.Local
  let update: (SetupAssistant.Local) -> Void
  @State private var agentCopied = false

  var body: some View {
    if let screen = assistant {
      VStack(spacing: 0) {
        Spacer(minLength: 0)
        VStack(spacing: 14) {
          Text(screen.heading)
            .font(.largeTitle.bold())
            .multilineTextAlignment(.center)
          Text(screen.sentence)
            .font(.title3)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
          if screen.isWorking {
            ProgressView().controlSize(.small)
          }
          details(screen)
          buttons(screen)
            .padding(.top, 8)
        }
        .frame(maxWidth: 480)
        .textSelection(.enabled)
        Spacer(minLength: 0)
        StepDots(current: screen.step.rawValue, count: SetupAssistant.Step.allCases.count)
          .padding(.bottom, 8)
      }
      .frame(maxWidth: .infinity)
    }
  }

  private var assistant: SetupAssistant? {
    var state = local
    state.agentCopied = agentCopied
    return SetupAssistant(
      progress: controller.progress, local: state, canActivate: controller.location.canActivate,
      uninstalling: controller.uninstalling.isRunning)
  }

  /// What the screen shows under its sentence: the mode choice, errors, and the messages that
  /// belong to it.
  @ViewBuilder
  private func details(_ screen: SetupAssistant) -> some View {
    if screen.step == .welcome {
      Text(DevelopmentNote(stage: flows.stage, connection: policy.connection).sentence)
        .font(.callout)
        .foregroundStyle(.secondary)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }
    if screen.step == .mode {
      if let status = policy.status {
        ModeControl(policy: policy, status: status)
      } else {
        Text("Tiny Bouncer cannot reach the extension yet. You can choose the mode later.")
          .font(.callout)
          .foregroundStyle(.secondary)
      }
      if let outcome = policy.changeOutcome {
        DecisionLine(outcome: outcome)
      }
    }
    if screen.showsErrors {
      ForEach(errorMessages, id: \.self) { error in
        Label(error, systemImage: "exclamationmark.triangle.fill")
          .font(.callout)
          .foregroundStyle(.red)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    ForEach(notes(screen), id: \.self) { note in
      Text(note)
        .font(.callout)
        .foregroundStyle(.secondary)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var errorMessages: [String] {
    controller.errors.entries.map(\.message)
  }

  private func notes(_ screen: SetupAssistant) -> [String] {
    var lines: [String] = []
    if screen.showsStaleDoor,
      StaleDoor.applies(
        policy.connection, setup: controller.progress, gaveUp: policy.retry.hasGivenUp)
    {
      lines.append(StaleDoor.headline + ". " + StaleDoor.detail)
    }
    if screen.showsNetworkCheck, let check = controller.networkCheck.sentence {
      lines.append(check)
    }
    if let uninstall = controller.uninstalling.sentence { lines.append(uninstall) }
    if let result = controller.lastResult { lines.append(result) }
    return lines
  }

  private func buttons(_ screen: SetupAssistant) -> some View {
    VStack(spacing: 10) {
      if let primary = screen.primary {
        Button(primary.title) { perform(primary) }
          .buttonStyle(.borderedProminent)
          .controlSize(.large)
          .keyboardShortcut(.defaultAction)
          .disabled(primary == .copyMCPConfig && !MCPCopy.available)
      }
      if let secondary = screen.secondary {
        Button(secondary.title) { perform(secondary) }
          .buttonStyle(.plain)
          .foregroundStyle(.secondary)
      }
    }
  }

  private func perform(_ action: SetupAssistant.Action) {
    var next = local
    switch action {
    case .getStarted:
      next.welcomeSeen = true
      update(next)
    case .showInFinder: controller.showInFinder()
    case .install: controller.install()
    case .tryAgain: controller.tryAgain()
    case .openSettings: controller.openApprovalSettings()
    case .keepFilter: controller.keep()
    case .continueFromMode:
      next.modeChosen = true
      update(next)
    case .copyMCPConfig:
      MCPCopy.copy()
      agentCopied = true
    case .maybeLater, .finish:
      next.agentDone = true
      update(next)
    }
  }
}

/// The small dots under a screen of the setup assistant: the one for the current step is filled.
private struct StepDots: View {
  let current: Int
  let count: Int

  var body: some View {
    HStack(spacing: 6) {
      ForEach(0..<count, id: \.self) { index in
        Circle()
          .fill(index == current ? Color.accentColor : Color.secondary.opacity(0.35))
          .frame(width: 7, height: 7)
      }
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel("Step \(current + 1) of \(count)")
  }
}

/// Copies the MCP server entry for the `tinybouncer-mcp` in this copy of the app (`MCPConfig`).
enum MCPCopy {
  static let server = MCPConfig.serverPath(appBundlePath: Bundle.main.bundleURL.path)

  static var available: Bool { FileManager.default.isExecutableFile(atPath: server) }

  static func copy() {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(MCPConfig.json(serverPath: server), forType: .string)
    AccessibilityNotification.Announcement("Copied the MCP server entry").post()
  }
}

/// The extension's recent flows, read only; fetched when Refresh is clicked. A filter bar narrows
/// the table, and the inspector on the right shows the selected flow. Decisions are in `AppLogic`.
struct RecentFlowsView: View {
  let flows: RecentFlowsModel
  let policy: PolicyModel
  @Binding var search: String
  @State private var selection: Set<FlowColumns.ID> = []
  @State private var notice: FlowActionNotice?
  @State private var allowing: FlowAllowDraft?
  @State private var allowingFor: FlowColumns?
  @State private var isWorking = false
  @State private var sortOrder = [KeyPathComparator(\FlowColumns.time, order: .reverse)]

  var body: some View {
    let visible = FlowFilter.visible(
      flows.rows, filter: FlowFilter(parsing: search), hidden: flows.hidden
    ).sorted(using: sortOrder)
    let chosen = visible.filter { selection.contains($0.id) }
    let selected = chosen.count == 1 ? chosen.first : nil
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
      if let empty = EmptyState.activity(
        total: flows.rows.count, visible: visible.count,
        filtering: !FlowFilter(parsing: search).isEmpty, hidden: flows.hidden.programs.count)
      {
        EmptyStateView(state: empty) { action in
          switch action {
          case .clearFilter: search = ""
          case .showHidden: flows.showHidden()
          case .refresh: flows.refresh()
          default: break
          }
        }
      } else {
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
          let rows = visible.filter { ids.contains($0.id) }
          if rows.count == 1, let row = rows.first {
            FlowActionButtons(row: row, perform: perform)
            Divider()
            Button("Hide \(row.program)") { flows.hide(row) }
          } else if rows.count > 1 {
            Button("Copy \(rows.count) Rows") { copy(FlowCopy.text(rows)) }
          }
        }
        .onCopyCommand {
          chosen.isEmpty
            ? []
            : [NSItemProvider(object: FlowCopy.text(chosen.sorted(using: sortOrder)) as NSString)]
        }
      }
      if let notice {
        FlowNoticeStrip(
          notice: notice, isWorking: isWorking,
          undo: { undo in
            isWorking = true
            Task {
              self.notice = await policy.session.undo(undo)
              isWorking = false
              policy.lookNow()
            }
          },
          dismiss: { self.notice = nil })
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
        get: { selected != nil }, set: { if !$0 { selection = [] } })
    ) {
      if let selected {
        FlowInspector(
          row: selected, policy: policy, hide: { flows.hide(selected) }, perform: perform
        )
        .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
      }
    }
    .sheet(item: $allowingFor) { row in
      if let draft = allowing {
        AllowSheet(
          draft: Binding(get: { allowing ?? draft }, set: { allowing = $0 }), app: row.appName,
          cancel: { allowingFor = nil },
          confirm: { change in
            allowingFor = nil
            make(change)
          })
      }
    }
  }

  /// Runs a menu or inspector action on `row`: copies at once, makes a block, opens the sheet.
  private func perform(_ action: FlowActions.Action, _ row: FlowColumns) {
    let offered = FlowActions(row)
    switch action {
    case .copyDestination: copy(FlowCopy.destinations([row]))
    case .copyRow: copy(FlowCopy.text([row]))
    case .blockApp: if let change = offered.blockApp() { make(change) }
    case .blockHost: if let change = offered.blockHost() { make(change) }
    case .allowHost:
      allowing = offered.allowDraft()
      allowingFor = allowing == nil ? nil : row
    }
  }

  private func make(_ change: FlowRuleChange) {
    isWorking = true
    Task {
      notice = await policy.session.make(change) { reason in await OwnerCheck.confirm(reason) }
      isWorking = false
      policy.lookNow()
    }
  }

  private func copy(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
  }
}

/// The actions a row offers, as buttons; a disabled one is followed by why.
private struct FlowActionButtons: View {
  let row: FlowColumns
  let perform: (FlowActions.Action, FlowColumns) -> Void

  var body: some View {
    ForEach(FlowActions(row).items) { item in
      Button(item.title) { perform(item.action, row) }
        .disabled(!item.isEnabled)
        .help(item.disabledReason ?? "")
      if let reason = item.disabledReason, item.action != .copyRow {
        Text(reason).font(.caption).foregroundStyle(.secondary)
      }
    }
  }
}

/// What a flow action made, with the way back.
private struct FlowNoticeStrip: View {
  let notice: FlowActionNotice
  let isWorking: Bool
  let undo: (RuleUndo) -> Void
  let dismiss: () -> Void

  var body: some View {
    HStack {
      Label(
        notice.message,
        systemImage: notice.succeeded ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
      )
      .symbolRenderingMode(.multicolor)
      .fixedSize(horizontal: false, vertical: true)
      Spacer()
      if let rule = notice.undo {
        Button("Undo") { undo(rule) }.disabled(isWorking)
      }
      Button("Dismiss", action: dismiss)
    }
    .padding(8)
    .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
    .accessibilityElement(children: .contain)
  }
}

/// "Allow <host> for <App>…": the alert's choices and the sentence that is confirmed.
private struct AllowSheet: View {
  @Binding var draft: FlowAllowDraft
  let app: String
  let cancel: () -> Void
  let confirm: (FlowRuleChange) -> Void

  var body: some View {
    Form {
      Picker(
        "Server",
        selection: Binding(get: { draft.selection.choice.server }, set: { draft.set(server: $0) })
      ) {
        ForEach(draft.servers, id: \.self) { Text(draft.label($0)).tag($0) }
      }
      Picker(
        "Port",
        selection: Binding(get: { draft.selection.choice.port }, set: { draft.set(port: $0) })
      ) {
        ForEach(draft.ports, id: \.self) { Text(draft.label($0)).tag($0) }
      }
      Picker(
        "How long",
        selection: Binding(
          get: { draft.selection.choice.duration }, set: { draft.set(duration: $0) })
      ) {
        ForEach(draft.durations, id: \.self) { Text(draft.label($0)).tag($0) }
      }
      Section {
        Text(draft.sentence).fontWeight(.semibold)
        if draft.needsPresence {
          Text("This is broad or lasting, so macOS asks for your Touch ID or password first.")
            .font(.callout).foregroundStyle(.secondary)
        }
      }
      HStack {
        Spacer()
        Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
        Button("Allow") {
          if let change = draft.change(at: Date()) { confirm(change) }
        }
        .keyboardShortcut(.defaultAction)
      }
    }
    .formStyle(.grouped)
    .frame(width: 440)
    .padding(.bottom, 8)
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
  let perform: (FlowActions.Action, FlowColumns) -> Void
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
      Section("Actions") {
        FlowActionButtons(row: row, perform: perform)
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

/// The command palette: a search field over a list, centered over the window, kept to the
/// keyboard: Up and Down move, Return runs, Escape closes. Which items there are and their order
/// is `CommandPalette`; running one is the window's `run`.
private struct PaletteView: View {
  let palette: CommandPalette
  let run: (PaletteAction) -> Void
  let close: () -> Void
  @State private var query = ""
  @State private var highlighted = 0
  @FocusState private var focused: Bool

  var body: some View {
    let results = palette.results(for: query)
    ZStack(alignment: .top) {
      Color.black.opacity(0.15)
        .contentShape(Rectangle())
        .onTapGesture(perform: close)
        .accessibilityHidden(true)
      VStack(spacing: 0) {
        HStack(spacing: 8) {
          Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
          TextField("Search actions, or app:name and host:name", text: $query)
            .textFieldStyle(.plain)
            .font(.title3)
            .focused($focused)
            .onSubmit {
              if results.indices.contains(highlighted) { run(results[highlighted].action) }
            }
            .onKeyPress(.upArrow) {
              highlighted = max(highlighted - 1, 0)
              return .handled
            }
            .onKeyPress(.downArrow) {
              highlighted = min(highlighted + 1, max(results.count - 1, 0))
              return .handled
            }
            .onKeyPress(.escape) {
              close()
              return .handled
            }
        }
        .padding(12)
        Divider()
        if results.isEmpty {
          Text("No matching action")
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, minHeight: 60)
        } else {
          ScrollViewReader { proxy in
            ScrollView {
              LazyVStack(spacing: 2) {
                ForEach(Array(results.enumerated()), id: \.element.id) { index, item in
                  Label(item.title, systemImage: item.symbol)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                      index == highlighted ? Color.accentColor.opacity(0.25) : .clear,
                      in: RoundedRectangle(cornerRadius: 6)
                    )
                    .contentShape(Rectangle())
                    .onTapGesture { run(item.action) }
                    .id(index)
                    .accessibilityAddTraits(index == highlighted ? .isSelected : [])
                }
              }
              .padding(6)
            }
            .frame(maxHeight: 320)
            .onChange(of: highlighted) { proxy.scrollTo(highlighted) }
          }
        }
      }
      .frame(width: 480)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
      .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
      .shadow(radius: 20, y: 8)
      .padding(.top, 80)
      .accessibilityElement(children: .contain)
      .accessibilityLabel("Command palette")
    }
    .onAppear { focused = true }
    // The best match is the one highlighted for each new query.
    .onChange(of: query) { highlighted = 0 }
    .onExitCommand(perform: close)
  }
}
