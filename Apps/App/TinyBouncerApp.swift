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
  }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
  let controller = FilterController()
  let flows = RecentFlowsModel()
  let policy = PolicyModel()
  let router = WindowRouter()

  func applicationDidFinishLaunching(_ notification: Notification) {
    controller.launched()
    watchBoard()
    policy.startWatching { [unowned self] in proposalsRead() }
  }

  /// After each read of the proposals, whatever the window shows: the tab the window opens on.
  private func proposalsRead() {
    router.proposalsRead(
      waiting: policy.board?.pending.count, setupComplete: controller.progress.isComplete)
  }

  /// Whenever the proposals as read change, by a read or after a decision: the number waiting
  /// on the Dock icon.
  private func watchBoard() {
    withObservationTracking {
      boardChanged(policy.board)
    } onChange: { [weak self] in
      Task { @MainActor in self?.watchBoard() }
    }
  }

  private func boardChanged(_ board: ProposalBoard?) {
    NSApp.dockTile.badgeLabel = ProposalGlance(board).badge
  }

  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    true
  }

  /// Quitting during the countdown counts as not keeping the filter: the app removes it first.
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    let waits = controller.prepareToQuit {
      sender.reply(toApplicationShouldTerminate: true)
    }
    return waits ? .terminateLater : .terminateNow
  }
}
