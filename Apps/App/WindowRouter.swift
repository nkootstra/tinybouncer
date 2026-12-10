import AppKit
import AppLogic
import Foundation
import Observation

/// Which tab the window shows, and the proposal it was asked to show, for everything that can send
/// the person there.
@MainActor
@Observable
final class WindowRouter {
  var tab = WindowTab.setup
  /// The proposal to bring into view on the Proposals tab; nil when none was asked for.
  var focus: UUID?
  @ObservationIgnored private var opening = WindowOpening()
  /// Opens the main window, or brings it forward; set by a view that lives as long as the app,
  /// since only views can open a SwiftUI window.
  @ObservationIgnored var openWindow: (() -> Void)?

  /// Shows `tab`, and on Proposals the proposal `focus`.
  func show(_ tab: WindowTab, focus: UUID? = nil) {
    self.tab = tab
    self.focus = focus
  }

  /// Opens the window, or brings it to the front, on `tab`, and on Proposals the proposal
  /// `focus`.
  func present(_ tab: WindowTab? = nil, focus: UUID? = nil) {
    if let tab { show(tab, focus: focus) }
    openWindow?()
    NSApp.activate()
  }

  /// The window opened: the next read of the proposals decides the tab again.
  func windowOpened() {
    opening.reopened()
  }

  /// The proposals were read or setup changed, `waiting` nil when the proposals were not read:
  /// once both are known after the window opened, it shows Proposals when any wait and setup is
  /// complete (`WindowOpening`).
  func proposalsRead(waiting: Int?, setup: SetupProgress) {
    if let tab = opening.read(waiting: waiting, setup: setup) { self.tab = tab }
  }
}
