import AppLogic
import Testing

private func version(_ text: String) -> ExtensionVersion { ExtensionVersion(described: text)! }

@Test(arguments: [
  ("1.0 (9)", "1.0 (6)", true),
  ("1.0 (10)", "1.0 (9)", true),
  ("1.0 (9)", "1.0 (9)", false),
  ("1.0 (6)", "1.0 (9)", false),
  ("1.1 (9)", "1.0 (9)", true),
  ("1.0.0 (9)", "1.0 (9)", false),
  ("2.0 (1)", "1.0 (9)", false),
])
func versionsCompareByBuildThenShortVersion(newer: String, older: String, isNewer: Bool) {
  #expect((version(newer) > version(older)) == isNewer)
}

@Test(arguments: [
  "", "1.0", "1.0 (9", "1.0 ()", "1.0 (x)", "(9)", "a (9)", "1.0 (1.2.3.4.5)", "1.0 (-1)",
])
func textThatIsNoVersionIsNoVersion(text: String) {
  #expect(ExtensionVersion(described: text) == nil)
}

/// What a look-up that finds `running`, with the app bundling `bundled`, makes of the flow.
private func update(
  bundled: String? = "1.0 (9)", running: SetupProgress.Extension = .enabled(version: "1.0 (6)"),
  update: SetupProgress.Update = .none, uninstalling: Bool = false,
  prepare: (inout InstallFlow) -> Void = { _ in }
) -> InstallFlow.Command? {
  var flow = InstallFlow(installPendingFromLastRun: false)
  prepare(&flow)
  return flow.updateFound(
    bundled: bundled.flatMap(ExtensionVersion.init(described:)), running: running, update: update,
    uninstalling: uninstalling)
}

@Test func aNewerBundledExtensionUpdatesTheRunningOne() {
  #expect(update() == .activate)
}

@Test func theDecisionTable() {
  // Same, older bundled: nothing, never a silent downgrade.
  #expect(update(running: .enabled(version: "1.0 (9)")) == nil)
  #expect(update(bundled: "1.0 (6)", running: .enabled(version: "1.0 (9)")) == nil)
  // Not known: no bundled version, no running version, an unreadable one, not enabled.
  #expect(update(bundled: nil) == nil)
  #expect(update(running: .enabled(version: nil)) == nil)
  #expect(update(running: .enabled(version: "unknown")) == nil)
  #expect(update(running: .notEnabled) == nil)
  #expect(update(running: .awaitingApproval) == nil)
  #expect(update(running: .notInstalled) == nil)
  // An update under way or waiting for a restart; an uninstall.
  #expect(update(update: .updating(from: "1.0 (6)", to: "1.0 (9)")) == nil)
  #expect(update(update: .restartNeeded) == nil)
  #expect(update(uninstalling: true) == nil)
  // A request in flight, a failed one, or the app outside /Applications.
  #expect(update { _ = $0.installClicked() } == nil)
  #expect(update { $0.activationFailed() } == nil)
  var outside = InstallFlow(installPendingFromLastRun: false, canActivate: false)
  #expect(
    outside.updateFound(
      bundled: version("1.0 (9)"), running: .enabled(version: "1.0 (6)"), update: .none,
      uninstalling: false) == nil)
}

/// One request per bundled version and run: a look-up after it finished, still finding the old
/// one, does not ask again.
@Test func theUpdateIsAskedForOnce() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  let old = SetupProgress.Extension.enabled(version: "1.0 (6)")
  #expect(
    flow.updateFound(bundled: version("1.0 (9)"), running: old, update: .none, uninstalling: false)
      == .activate)
  #expect(
    flow.updateFound(bundled: version("1.0 (9)"), running: old, update: .none, uninstalling: false)
      == nil)
  #expect(flow.activationFinished(active: true) == nil)
  #expect(
    flow.updateFound(bundled: version("1.0 (9)"), running: old, update: .none, uninstalling: false)
      == nil)
  #expect(
    flow.updateFound(bundled: version("1.0 (10)"), running: old, update: .none, uninstalling: false)
      == .activate)
}

/// The update takes no permit to save: finishing it saves nothing and starts no countdown.
@Test func finishingAnUpdateSavesNothing() {
  var flow = InstallFlow(installPendingFromLastRun: false)
  #expect(
    flow.updateFound(
      bundled: version("1.0 (9)"), running: .enabled(version: "1.0 (6)"), update: .none,
      uninstalling: false) == .activate)
  #expect(flow.activationFinished(active: true) == nil)
  #expect(!flow.installPending)
}

/// An install that was pending still saves, as the flow says, whichever request finishes first.
@Test func anInstallPendingStillSavesOnceAfterAnUpdate() {
  var flow = InstallFlow(installPendingFromLastRun: true)
  #expect(flow.found(awaitingApproval: false, uninstalling: false) == .activate)
  #expect(
    flow.updateFound(
      bundled: version("1.0 (9)"), running: .enabled(version: "1.0 (6)"), update: .none,
      uninstalling: false) == nil)
  #expect(flow.activationFinished(active: true) == .saveFilterIfNone)
}
