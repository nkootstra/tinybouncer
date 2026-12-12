import AppLogic
import Testing

private let enabled = SetupProgress.Extension.enabled(version: "1")
private let seen = SetupAssistant.Local(welcomeSeen: true)

private func screen(
  _ progress: SetupProgress, _ local: SetupAssistant.Local = seen, canActivate: Bool = true,
  uninstalling: Bool = false
) -> SetupAssistant? {
  SetupAssistant(
    progress: progress, local: local, canActivate: canActivate, uninstalling: uninstalling)
}

struct SetupCase: Sendable {
  let name: String
  let progress: SetupProgress
  let local: SetupAssistant.Local
  let step: SetupAssistant.Step?
  let primary: SetupAssistant.Action?
  let secondary: SetupAssistant.Action?
}

let setupCases: [SetupCase] = [
  SetupCase(
    name: "first run starts at the welcome", progress: SetupProgress(),
    local: SetupAssistant.Local(), step: .welcome, primary: .getStarted, secondary: nil),
  SetupCase(
    name: "nothing known yet waits on the system", progress: SetupProgress(),
    local: seen, step: .install, primary: nil, secondary: .openSettings),
  SetupCase(
    name: "not installed offers the install",
    progress: SetupProgress(extensionState: .notInstalled, filter: .notInstalled),
    local: seen, step: .install, primary: .install, secondary: nil),
  SetupCase(
    name: "an activation under way waits",
    progress: SetupProgress(extensionState: .requested, filter: .notInstalled),
    local: seen, step: .install, primary: nil, secondary: .openSettings),
  SetupCase(
    name: "a waiting approval moves to the approve screen",
    progress: SetupProgress(extensionState: .awaitingApproval, filter: .notInstalled),
    local: seen, step: .approve, primary: .openSettings, secondary: nil),
  SetupCase(
    name: "installed but not turned on is an approval too",
    progress: SetupProgress(extensionState: .notEnabled, filter: .notInstalled),
    local: seen, step: .approve, primary: .openSettings, secondary: nil),
  SetupCase(
    name: "approved, the save waits for macOS",
    progress: SetupProgress(extensionState: enabled, filter: .notInstalled, save: .saving),
    local: seen, step: .install, primary: nil, secondary: .openSettings),
  SetupCase(
    name: "a refused save offers try again",
    progress: SetupProgress(extensionState: enabled, filter: .notInstalled, save: .denied),
    local: seen, step: .install, primary: .tryAgain, secondary: nil),
  SetupCase(
    name: "a filter turned off offers the install again",
    progress: SetupProgress(extensionState: enabled, filter: .off),
    local: seen, step: .install, primary: .install, secondary: nil),
  SetupCase(
    name: "the countdown asks to keep it",
    progress: SetupProgress(
      extensionState: enabled, filter: .on, confirmation: .counting(secondsLeft: 40)),
    local: seen, step: .keep, primary: .keepFilter, secondary: nil),
  SetupCase(
    name: "a filter not kept is back at the install",
    progress: SetupProgress(extensionState: enabled, filter: .on, confirmation: .removing),
    local: seen, step: .install, primary: nil, secondary: .openSettings),
  SetupCase(
    name: "kept, the mode comes next",
    progress: SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept),
    local: seen, step: .mode, primary: .continueFromMode, secondary: nil),
  SetupCase(
    name: "then the agent",
    progress: SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept),
    local: SetupAssistant.Local(welcomeSeen: true, modeChosen: true), step: .agent,
    primary: .copyMCPConfig, secondary: .maybeLater),
  SetupCase(
    name: "after copying, the quiet button finishes",
    progress: SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept),
    local: SetupAssistant.Local(welcomeSeen: true, modeChosen: true, agentCopied: true),
    step: .agent, primary: .copyMCPConfig, secondary: .finish),
  SetupCase(
    name: "finished",
    progress: SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept),
    local: SetupAssistant.Local(welcomeSeen: true, modeChosen: true, agentDone: true),
    step: nil, primary: nil, secondary: nil),
  SetupCase(
    name: "a returning user with setup complete never sees it",
    progress: SetupProgress(extensionState: enabled, filter: .on),
    local: SetupAssistant.Local(), step: nil, primary: nil, secondary: nil),
  SetupCase(
    name: "a finished user whose filter was removed starts again at the install",
    progress: SetupProgress(extensionState: enabled, filter: .notInstalled),
    local: SetupAssistant.Local(welcomeSeen: true, modeChosen: true, agentDone: true),
    step: .install, primary: .install, secondary: nil),
]

@Test(arguments: setupCases)
func theScreenFollowsTheProgress(_ c: SetupCase) {
  let shown = screen(c.progress, c.local)
  #expect(shown?.step == c.step, Comment(rawValue: c.name))
  #expect(shown?.primary == c.primary, Comment(rawValue: c.name))
  #expect(shown?.secondary == c.secondary, Comment(rawValue: c.name))
}

@Test func outsideApplicationsTheInstallSaysWhereToMoveTheApp() {
  let shown = screen(
    SetupProgress(extensionState: .notInstalled, filter: .notInstalled), canActivate: false)
  #expect(shown?.step == .install)
  #expect(shown?.primary == .showInFinder)
}

/// The mode screen recommends Quiet in plain words and names the others.
@Test func theModeScreenRecommendsQuiet() throws {
  let shown = try #require(
    screen(
      SetupProgress(extensionState: enabled, filter: .on, confirmation: .kept), seen))
  #expect(shown.step == .mode)
  #expect(
    shown.sentence.hasPrefix(
      "Quiet is recommended: apps you can trust connect without asking; Tiny Bouncer asks only"
        + " about unsigned or untrusted code. Everything is listed in Activity."))
  #expect(shown.sentence.contains("Alert: ask about every new connection."))
  #expect(shown.sentence.contains("Allow unknown") && shown.sentence.contains("Deny unknown"))
}

@Test func aRestartIsAskedForOnTheInstallScreen() {
  let shown = screen(
    SetupProgress(extensionState: .activatedAfterRestart, filter: .notInstalled))
  #expect(shown?.step == .install)
  #expect(shown?.primary == nil)
  #expect(shown?.sentence.contains("Restart the Mac") == true)
}

@Test func everyScreenHasOneHeadingAndAtMostTwoButtons() throws {
  for c in setupCases {
    guard let shown = screen(c.progress, c.local) else { continue }
    #expect(!shown.heading.isEmpty)
    #expect(!shown.sentence.isEmpty)
    #expect(
      shown.primary != nil || shown.secondary != nil || shown.isWorking || shown.step == .install)
    #expect(shown.indicator == "Step \(shown.step.rawValue + 1) of 6")
  }
}

@Test func errorsStayOnTheStepsTheySpeakAbout() {
  let shown = SetupAssistant.Step.allCases.compactMap { step in
    setupCases.lazy.compactMap { screen($0.progress, $0.local) }.first { $0.step == step }
  }
  #expect(shown.count == 6)
  #expect(shown.filter(\.showsErrors).map(\.step) == [.install, .approve, .keep])
  #expect(shown.filter(\.showsStaleDoor).map(\.step) == [.keep, .mode, .agent])
  #expect(shown.filter(\.showsNetworkCheck).map(\.step) == [.install, .keep, .mode])
}

@Test func theKeepScreenSaysTheSecondsLeft() {
  let shown = screen(
    SetupProgress(
      extensionState: enabled, filter: .on, confirmation: .counting(secondsLeft: 17)))
  #expect(shown?.sentence.contains("17 seconds") == true)
}
