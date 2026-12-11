import AppKit
import AppLogic
import Observation
import SwiftUI

@main
struct TinyBouncerApp: App {
  @NSApplicationDelegateAdaptor private var delegate: AppDelegate

  var body: some Scene {
    Window("Tiny Bouncer", id: "main") {
      ContentView(
        controller: delegate.controller, flows: delegate.flows, policy: delegate.policy,
        router: delegate.router)
    }
    .windowResizability(.contentMinSize)

    MenuBarExtra {
      MenuBarPopover(
        controller: delegate.controller, policy: delegate.policy, flows: delegate.flows,
        router: delegate.router)
    } label: {
      MenuBarLabel(
        controller: delegate.controller, policy: delegate.policy, router: delegate.router)
    }
    .menuBarExtraStyle(.window)
  }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
  let controller = FilterController()
  let flows = RecentFlowsModel()
  let policy = PolicyModel()
  let router = WindowRouter()
  private lazy var notifier = ProposalNotifier(router: router)
  private var arrivals = ProposalArrivals()
  private var allowArrivals = AgentAllowArrivals()

  func applicationWillFinishLaunching(_ notification: Notification) {
    notifier.register()
    // Before the launch's responses arrive: a click on Undo may be what launched the app.
    notifier.undo = { [unowned self] rule, revision in
      Task {
        await policy.undo(rule: rule, revision: revision)
        if let outcome = policy.undoOutcome, !outcome.succeeded {
          notifier.post([.undoFailed(message: outcome.message)])
        }
      }
    }
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    controller.launched()
    watchBoard()
    watchAllows()
    policy.startWatching { [unowned self] in proposalsRead() }
  }

  /// After each read of the proposals, whatever the window shows: the tab the window opens on.
  private func proposalsRead() {
    router.proposalsRead(waiting: policy.board?.pending.count, setup: controller.progress)
  }

  /// Whenever the proposals as read change, by a read or after a decision: the number waiting
  /// on the Dock icon, and a notification for each new one while the window is not in front.
  private func watchBoard() {
    withObservationTracking {
      boardChanged(policy.board)
    } onChange: { [weak self] in
      Task { @MainActor in self?.watchBoard() }
    }
  }

  /// Whenever the narrow allows as read change: a notification for each new one, with Undo.
  private func watchAllows() {
    withObservationTracking {
      notifier.post(
        AgentAllowNotice.notices(for: allowArrivals.read(policy.agentAllows), now: Date()))
    } onChange: { [weak self] in
      Task { @MainActor in self?.watchAllows() }
    }
  }

  private func boardChanged(_ board: ProposalBoard?) {
    NSApp.dockTile.badgeLabel = ProposalGlance(board).badge
    notifier.post(ProposalNotice.notices(for: arrivals.read(board)))
  }

  /// Closing the window leaves the app in the menu bar, watching for proposals. A countdown that
  /// runs then still removes the filter at its end unless it is kept, from the window or the
  /// menu-bar item.
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    false
  }

  /// Quitting during the countdown counts as not keeping the filter: the app removes it first.
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    let waits = controller.prepareToQuit {
      sender.reply(toApplicationShouldTerminate: true)
    }
    return waits ? .terminateLater : .terminateNow
  }
}
