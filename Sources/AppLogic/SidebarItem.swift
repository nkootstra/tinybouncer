/// A row of the window's source-list sidebar, and so the page the detail column shows. Everything
/// that sends the person somewhere (the menu-bar item, a notification, Show All, the window
/// opening) names one of these.
public enum SidebarItem: String, CaseIterable, Hashable, Sendable {
  /// The filter, the mode and the settings in plain words (the Status page).
  case overview
  /// The extension's recent flows.
  case activity
  case rules
  /// The proposals waiting for a person and the resolved ones.
  case requests
  /// The first-run steps; a row only until setup is complete.
  case setup

  public var title: String {
    switch self {
    case .overview: "Overview"
    case .activity: "Activity"
    case .rules: "Rules"
    case .requests: "Requests"
    case .setup: "Setup"
    }
  }

  /// The SF Symbol on the row.
  public var symbol: String {
    switch self {
    case .overview: "gauge.with.dots.needle.33percent"
    case .activity: "list.bullet.rectangle"
    case .rules: "list.bullet"
    case .requests: "tray.full"
    case .setup: "checklist"
    }
  }

  /// The rows to show, top to bottom: Setup comes first while the setup assistant has a screen to
  /// show (`SetupAssistant`), and is gone after.
  public static func rows(showingSetup: Bool) -> [SidebarItem] {
    let rest: [SidebarItem] = [.overview, .activity, .rules, .requests]
    return showingSetup ? [.setup] + rest : rest
  }

  /// The count on the row, nil for none: only Requests has one, the number of proposals waiting.
  public func badge(_ glance: ProposalGlance) -> Int? {
    self == .requests && glance.count > 0 ? glance.count : nil
  }

  /// The row to show for the one asked for: Setup is not a row once the assistant is over, so it
  /// gives way to Overview.
  public func shown(showingSetup: Bool) -> SidebarItem {
    self == .setup && !showingSetup ? .overview : self
  }
}
