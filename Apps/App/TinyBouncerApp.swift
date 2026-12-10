import AppKit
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
