import AppKit
import AppLogic
import Foundation
import Observation

/// Which sidebar row the window shows, and the proposal it was asked to show, for everything that
/// can send
/// the person there.
@MainActor
@Observable
final class WindowRouter {
  var item = SidebarItem.setup
  /// The proposal to bring into view on Requests; nil when none was asked for.
  var focus: UUID?
  /// Whether the command palette is open over the window.
  var paletteOpen = false
  /// The Activity page's search text, kept here so the palette can set it.
  var activitySearch = ""
  @ObservationIgnored private var opening = WindowOpening()
  /// Opens the main window, or brings it forward; set by a view that lives as long as the app,
  /// since only views can open a SwiftUI window.
  @ObservationIgnored var openWindow: (() -> Void)?

  /// Shows `item`, and on Requests the proposal `focus`.
  func show(_ item: SidebarItem, focus: UUID? = nil) {
    self.item = item
    self.focus = focus
  }

  /// Opens the window, or brings it to the front, on `item`, and on Requests the proposal
  /// `focus`.
  func present(_ item: SidebarItem? = nil, focus: UUID? = nil) {
    if let item { show(item, focus: focus) }
    openWindow?()
    NSApp.activate()
  }

  /// Opens the window, or brings it forward, with the command palette over it.
  func presentPalette() {
    present()
    paletteOpen = true
  }

  /// The window opened: the next read of the proposals decides the row again.
  func windowOpened() {
    opening.reopened()
  }

  /// The proposals were read or setup changed, `waiting` nil when the proposals were not read:
  /// once both are known after the window opened, it shows Requests when any wait and setup is
  /// complete (`WindowOpening`).
  func proposalsRead(waiting: Int?, setup: SetupProgress) {
    if let item = opening.read(waiting: waiting, setup: setup) { self.item = item }
  }
}
