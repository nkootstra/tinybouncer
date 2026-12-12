import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private func status(
  filter: FilterState = .running, mode: OperationMode = .alert, storeIssue: StoreIssue? = nil,
  access: AgentAccess? = .off, narrow: AgentNarrowAllow? = .off
) -> FirewallStatus {
  FirewallStatus(
    filter: filter, mode: mode, extensionHealth: .healthy, storeIssue: storeIssue,
    agentAccess: access, agentNarrowAllow: narrow, productVersion: "0.1.0")
}

private func palette(
  _ status: FirewallStatus? = status(), setup: Bool = false, install: Bool = true,
  uninstalling: Bool = false, mcp: Bool = true
) -> CommandPalette {
  CommandPalette(
    .init(
      status: status, showingSetup: setup, canInstall: install, uninstalling: uninstalling,
      mcpAvailable: mcp))
}

private func titles(_ palette: CommandPalette, _ query: String = "") -> [String] {
  palette.results(for: query).map(\.title)
}

@Test func theRowsAreOfferedAsTheSidebarShowsThem() {
  let rows = ["Overview", "Activity", "Rules", "Requests"].map { "Go to \($0)" }
  #expect(titles(palette()).prefix(4) == rows[...])
  #expect(!titles(palette()).contains("Go to Setup"))
  #expect(titles(palette(setup: true)).first == "Go to Setup")
}

@Test func onlyWhatCanBeDoneNowIsOffered() {
  let running = titles(palette(status(mode: .alert)))
  #expect(running.contains("Pause filter for 15 minutes"))
  #expect(!running.contains("Resume filter"))
  #expect(!running.contains("Switch mode to Alert"))
  #expect(running.contains("Switch mode to Allow unknown"))
  #expect(running.contains("Switch mode to Deny unknown"))
  #expect(running.contains("Turn agent access on"))
  #expect(running.contains("Turn agents' narrow allows on"))

  let until = Date(timeIntervalSince1970: 1_800_000_000)
  let paused = titles(
    palette(status(filter: .paused(until: until), mode: .silentDeny, access: .on, narrow: .on)))
  #expect(paused.contains("Resume filter"))
  #expect(!paused.contains { $0.hasPrefix("Pause") })
  #expect(!paused.contains("Switch mode to Deny unknown"))
  #expect(paused.contains("Turn agent access off"))
  #expect(paused.contains("Turn agents' narrow allows off"))
}

@Test func withoutAStatusNothingThatChangesPolicyIsOffered() {
  let all = titles(palette(nil))
  #expect(
    !all.contains {
      $0.hasPrefix("Pause") || $0.hasPrefix("Resume") || $0.hasPrefix("Switch")
        || $0.hasPrefix("Turn")
    })
  #expect(all.contains("Go to Overview"))
}

@Test func aDegradedOrOlderServiceOffersNoSwitches() {
  let degraded = titles(palette(status(storeIssue: .unreadable)))
  #expect(!degraded.contains { $0.hasPrefix("Switch") || $0.hasPrefix("Turn") })
  let older = titles(palette(status(access: nil, narrow: nil)))
  #expect(!older.contains { $0.hasPrefix("Turn") })
  #expect(older.contains("Switch mode to Deny unknown"))
}

@Test func installingCopyingAndUninstallingFollowTheToolbar() {
  let normal = titles(palette())
  #expect(normal.contains("Install filter"))
  #expect(normal.contains("Remove filter"))
  #expect(normal.contains("Uninstall Tiny Bouncer…"))
  #expect(normal.contains("Copy MCP setup"))
  let limited = titles(palette(install: false, uninstalling: true, mcp: false))
  #expect(!limited.contains("Install filter"))
  #expect(!limited.contains("Uninstall Tiny Bouncer…"))
  #expect(!limited.contains("Copy MCP setup"))
  #expect(limited.contains("Remove filter"))
}

/// The same item list is found by title, by keyword, and by the letters in order.
@Test(arguments: [
  ("act", "Go to Activity"),
  ("rules", "Go to Rules"),
  ("ACTIVITY", "Go to Activity"),
  ("deny", "Switch mode to Deny unknown"),
  ("claude", "Copy MCP setup"),
  ("unpause", "Resume filter"),
  ("gta", "Go to Activity"),
  ("cafe", nil),
])
func queriesFindByTitleKeywordAndLetters(query: String, first: String?) {
  let until = Date(timeIntervalSince1970: 1_800_000_000)
  let found = titles(palette(status(filter: .paused(until: until))), query)
  #expect(found.first == first)
}

/// Prefix of the title, then the start of a title word, then inside a word, then a keyword, then
/// the letters in order; ties keep the listed order.
@Test func betterMatchesComeFirst() {
  let found = titles(palette(), "re")
  let remove = found.firstIndex(of: "Remove filter")!  // prefix
  let requests = found.firstIndex(of: "Go to Requests")!  // word start
  let uninstall = found.firstIndex(of: "Uninstall Tiny Bouncer…")!  // keyword "remove"
  #expect(remove < requests)
  #expect(requests < uninstall)
  // "ode" is inside "mode" only: after the word starts "o" finds in "Go to Overview".
  #expect(titles(palette(), "o").first == "Go to Overview")
  #expect(titles(palette(), "ode").first?.hasPrefix("Switch mode") == true)
  // Listed order breaks a tie.
  #expect(titles(palette(), "go to").prefix(2) == ["Go to Overview", "Go to Activity"])
}

@Test func everyWordMustFind() {
  #expect(titles(palette(), "go req") == ["Go to Requests"])
  #expect(titles(palette(), "go zzz").isEmpty)
}

@Test(arguments: [
  ("app:safari", "app:safari", "Show Activity for app safari"),
  ("HOST:example.com", "host:example.com", "Show Activity for host example.com"),
])
func appAndHostQueriesOfferActivity(query: String, search: String, title: String) {
  let first = palette().results(for: query).first
  #expect(first?.action == .showActivity(search: search))
  #expect(first?.title == title)
}

@Test(arguments: [
  "app:", "host: ", "port:443", "app:a b", "app:" + String(repeating: "x", count: 81),
])
func otherQueriesOfferNoActivity(query: String) {
  #expect(!palette().results(for: query).contains { $0.action.isShowActivity })
}

@Test func everyItemHasASymbolAndAUniqueAction() {
  let items = palette(status(), setup: true).items
  #expect(!items.contains { $0.symbol.isEmpty })
  #expect(Set(items.map(\.action)).count == items.count)
}

extension PaletteAction {
  fileprivate var isShowActivity: Bool {
    if case .showActivity = self { true } else { false }
  }
}
