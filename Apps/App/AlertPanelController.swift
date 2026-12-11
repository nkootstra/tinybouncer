import AppKit
import AppLogic
import Observation
import SwiftUI

/// Shows the connection alerts in a floating panel that stays above other windows and never takes
/// focus from what the person is doing: non-activating, it does not make Tiny Bouncer the active
/// app, and it is only key once clicked. Several alerts queue in it, one at a time. Keys go to
/// `PanelKey`: Escape denies once; Return, Space and the rest do nothing, so no key allows.
@MainActor
final class AlertPanelController {
  private let model: AlertModel
  private let panel: AlertPanel

  init(model: AlertModel) {
    self.model = model
    panel = AlertPanel { [model] key in model.key(key) }
    panel.contentView = NSHostingView(rootView: AlertPanelView(model: model))
  }

  /// Whether the panel is showing and on a screen where the person can see it.
  var canBeSeen: Bool { panel.isVisible && panel.occlusionState.contains(.visible) }

  /// Shows the panel while an alert is open and hides it when none is.
  func update() {
    if model.queue.current == nil {
      panel.orderOut(nil)
      return
    }
    let size = panel.contentView?.fittingSize ?? NSSize(width: 380, height: 220)
    panel.setContentSize(size)
    if !panel.isVisible { position() }
    panel.orderFrontRegardless()
  }

  /// Top right of the main screen, where notifications appear, below the menu bar.
  private func position() {
    guard let area = NSScreen.main?.visibleFrame else { return }
    let size = panel.frame.size
    panel.setFrameOrigin(NSPoint(x: area.maxX - size.width - 16, y: area.maxY - size.height - 16))
  }
}

/// An NSPanel that does not activate the app, floats above other windows and hands each key to a
/// closure, never to a default button.
private final class AlertPanel: NSPanel {
  private let onKey: (PanelKey) -> Void

  init(onKey: @escaping (PanelKey) -> Void) {
    self.onKey = onKey
    super.init(
      contentRect: NSRect(x: 0, y: 0, width: 380, height: 220),
      styleMask: [.titled, .nonactivatingPanel, .utilityWindow], backing: .buffered, defer: true)
    title = "Tiny Bouncer"
    level = .floating
    isFloatingPanel = true
    becomesKeyOnlyIfNeeded = true
    hidesOnDeactivate = false
    isReleasedWhenClosed = false
    collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
  }

  override var canBecomeMain: Bool { false }

  override func keyDown(with event: NSEvent) {
    switch event.keyCode {
    case 53: onKey(.escape)
    case 36, 76: onKey(.return)
    case 49: onKey(.space)
    default: onKey(.other)
    }
  }

  override func cancelOperation(_ sender: Any?) {
    onKey(.escape)
  }
}
