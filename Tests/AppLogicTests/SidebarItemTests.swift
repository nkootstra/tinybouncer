import AppLogic
import Testing

/// Setup is the first row while setup is not complete, and no row after.
@Test(arguments: [
  (true, [SidebarItem.setup, .overview, .activity, .rules, .requests]),
  (false, [.overview, .activity, .rules, .requests]),
])
func setupIsARowOnlyWhileTheAssistantHasAScreen(showing: Bool, rows: [SidebarItem]) {
  #expect(SidebarItem.rows(showingSetup: showing) == rows)
}

/// Asking for Setup once it is complete lands on Overview; every other row stays.
@Test func setupGivesWayToOverviewWhenComplete() {
  #expect(SidebarItem.setup.shown(showingSetup: false) == .overview)
  #expect(SidebarItem.setup.shown(showingSetup: true) == .setup)
  for item in SidebarItem.allCases where item != .setup {
    #expect(item.shown(showingSetup: false) == item)
    #expect(item.shown(showingSetup: true) == item)
  }
}

@Test func everyRowHasATitleAndASymbol() {
  #expect(
    SidebarItem.allCases.map(\.title) == ["Overview", "Activity", "Rules", "Requests", "Setup"])
  let symbols = SidebarItem.allCases.map(\.symbol)
  #expect(!symbols.contains(""))
  #expect(Set(symbols).count == symbols.count)
}
