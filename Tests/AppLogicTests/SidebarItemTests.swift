import AppLogic
import Testing

private let enabled = SetupProgress.Extension.enabled(version: "1")
private let done = SetupProgress(extensionState: enabled, filter: .on)
private let unfinished = SetupProgress(extensionState: enabled, filter: .notInstalled)

/// Setup is the first row while setup is not complete, and no row after.
@Test(arguments: [
  (SetupProgress(), [SidebarItem.setup, .overview, .activity, .rules, .requests]),
  (unfinished, [.setup, .overview, .activity, .rules, .requests]),
  (done, [.overview, .activity, .rules, .requests]),
])
func setupIsARowOnlyWhileItIsIncomplete(progress: SetupProgress, rows: [SidebarItem]) {
  #expect(SidebarItem.rows(setup: progress) == rows)
}

/// Asking for Setup once it is complete lands on Overview; every other row stays.
@Test func setupGivesWayToOverviewWhenComplete() {
  #expect(SidebarItem.setup.shown(setup: done) == .overview)
  #expect(SidebarItem.setup.shown(setup: unfinished) == .setup)
  for item in SidebarItem.allCases where item != .setup {
    #expect(item.shown(setup: done) == item)
    #expect(item.shown(setup: unfinished) == item)
  }
}

@Test func everyRowHasATitleAndASymbol() {
  #expect(
    SidebarItem.allCases.map(\.title) == ["Overview", "Activity", "Rules", "Requests", "Setup"])
  let symbols = SidebarItem.allCases.map(\.symbol)
  #expect(!symbols.contains(""))
  #expect(Set(symbols).count == symbols.count)
}
