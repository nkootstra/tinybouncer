/// The first-run Setup page as a setup assistant: one decision per screen, with one large heading,
/// a sentence or two, one primary button and at most one quiet secondary.
///
/// Which screen shows follows `SetupProgress` (what macOS and the extension say), never a guess of
/// the view's; only what the person did that the system cannot tell (`Local`) comes in beside it.
/// The assistant is over, and `init` gives nil, once the person has finished the last screen, and
/// for a person whose setup was complete before they ever saw the welcome (an earlier version's
/// user), who never sees these screens.
public struct SetupAssistant: Equatable, Sendable {
  public enum Step: Int, CaseIterable, Equatable, Sendable {
    case welcome, install, approve, keep, mode, agent
  }

  /// What the person has done that the system cannot tell, kept by the app between runs except
  /// `agentCopied`.
  public struct Local: Equatable, Sendable {
    public var welcomeSeen: Bool
    public var modeChosen: Bool
    /// The agent screen was finished: copied and finished, or skipped.
    public var agentDone: Bool
    /// The MCP entry was copied on the agent screen just now; not kept.
    public var agentCopied: Bool

    public init(
      welcomeSeen: Bool = false, modeChosen: Bool = false, agentDone: Bool = false,
      agentCopied: Bool = false
    ) {
      self.welcomeSeen = welcomeSeen
      self.modeChosen = modeChosen
      self.agentDone = agentDone
      self.agentCopied = agentCopied
    }
  }

  /// A button's meaning; the app maps each onto one existing call.
  public enum Action: Equatable, Sendable {
    case getStarted
    case showInFinder
    case install
    case tryAgain
    case openSettings
    case keepFilter
    case continueFromMode
    case copyMCPConfig
    /// Ends the agent screen without copying.
    case maybeLater
    /// Ends the agent screen after copying.
    case finish

    public var title: String {
      switch self {
      case .getStarted: "Get Started"
      case .showInFinder: "Show in Finder"
      case .install: "Install the Filter"
      case .tryAgain: "Try Again"
      case .openSettings: "Open System Settings"
      case .keepFilter: "Keep Filter"
      case .continueFromMode: "Continue"
      case .copyMCPConfig: "Copy MCP Setup"
      case .maybeLater: "Maybe Later"
      case .finish: "Finish"
      }
    }
  }

  public let step: Step
  public let heading: String
  public let sentence: String
  public let primary: Action?
  public let secondary: Action?
  /// Something is under way and nothing waits on the person: the screen shows a spinner.
  public let isWorking: Bool

  /// "Step 2 of 6".
  public var indicator: String { "Step \(step.rawValue + 1) of \(Step.allCases.count)" }

  /// The screen to show, or nil when the assistant is over. `canActivate` and `uninstalling` are
  /// as for `SetupProgress.nextAction`.
  public init?(
    progress: SetupProgress, local: Local, canActivate: Bool, uninstalling: Bool
  ) {
    let step: Step
    if local.welcomeSeen {
      step = Self.step(progress: progress, local: local)
    } else if progress.isComplete {
      return nil
    } else {
      step = .welcome
    }
    guard
      let shown = Self.screen(
        step, progress: progress, local: local, canActivate: canActivate,
        uninstalling: uninstalling)
    else { return nil }
    self = shown
  }

  private init(
    _ step: Step, _ heading: String, _ sentence: String, primary: Action? = nil,
    secondary: Action? = nil, isWorking: Bool = false
  ) {
    self.step = step
    self.heading = heading
    self.sentence = sentence
    self.primary = primary
    self.secondary = secondary
    self.isWorking = isWorking
  }

  /// The step once the welcome is past.
  private static func step(progress: SetupProgress, local: Local) -> Step {
    if progress.awaitsApproval || progress.extensionState == .notEnabled { return .approve }
    guard case .enabled = progress.extensionState, progress.update == .none,
      progress.filter == .on
    else { return .install }
    if progress.confirmation == .removing { return .install }
    if case .counting = progress.confirmation { return .keep }
    if !local.modeChosen { return .mode }
    return .agent
  }

  private static func screen(
    _ step: Step, progress: SetupProgress, local: Local, canActivate: Bool, uninstalling: Bool
  ) -> SetupAssistant? {
    switch step {
    case .welcome:
      return SetupAssistant(
        .welcome, "Welcome to Tiny Bouncer",
        "Tiny Bouncer decides which apps may connect to the network, and lets you and your agents"
          + " change those rules.",
        primary: .getStarted)
    case .install:
      return install(progress: progress, canActivate: canActivate, uninstalling: uninstalling)
    case .approve:
      return SetupAssistant(
        .approve, "Approve in System Settings",
        "Turn on Tiny Bouncer in System Settings. This page moves on by itself once you have.\n\n"
          + SetupProgress.approvalSentence,
        primary: .openSettings, isWorking: progress.awaitsApproval)
    case .keep:
      guard case .counting(let seconds) = progress.confirmation else { return nil }
      return SetupAssistant(
        .keep, "Keep the filter?",
        "The filter is on and is removed in \(seconds) seconds unless you keep it. If other sites"
          + " still load, click Keep Filter.",
        primary: .keepFilter)
    case .mode:
      return SetupAssistant(
        .mode, "What happens to a new connection",
        "Quiet is recommended: apps you can trust connect without asking; Tiny Bouncer asks only"
          + " about unsigned or untrusted code. Everything is listed in Activity.\n\n"
          + "Alert: ask about every new connection. Allow unknown lets a connection no rule covers"
          + " through; Deny unknown blocks it. You can change this later in the menu bar.",
        primary: .continueFromMode)
    case .agent:
      return local.agentDone
        ? nil
        : SetupAssistant(
          .agent, "Connect an agent (optional)",
          local.agentCopied
            ? "Copied. Paste it into the agent's MCP configuration. Agents can then read the"
              + " rules and propose changes; you approve each one."
            : "Agents can read the rules and propose changes through MCP; you approve each one."
              + " Copy the setup to paste into an agent.",
          primary: .copyMCPConfig, secondary: local.agentCopied ? .finish : .maybeLater)
    }
  }

  private static func install(
    progress: SetupProgress, canActivate: Bool, uninstalling: Bool
  ) -> SetupAssistant {
    let heading = "Install the filter"
    if progress.update == .restartNeeded || progress.extensionState == .activatedAfterRestart {
      return SetupAssistant(
        .install, heading, "Restart the Mac to finish installing, then open Tiny Bouncer again.")
    }
    let primary = progress.nextAction(canActivate: canActivate, uninstalling: uninstalling)
    if !canActivate {
      return SetupAssistant(
        .install, heading, AppLocation.elsewhereSentence, primary: .showInFinder)
    }
    switch primary {
    case .install:
      let sentence =
        progress.filter == .off
        ? "The filter is installed but turned off. Install it again to turn it on."
        : "Tiny Bouncer installs a network filter. macOS asks you to approve it, and to allow"
          + " filtering network content."
      return SetupAssistant(.install, heading, sentence, primary: .install)
    case .tryAgain:
      return SetupAssistant(
        .install, heading, FilterSaveFailure.permissionDenied.sentence, primary: .tryAgain)
    default:
      let sentence =
        progress.confirmation == .removing
        ? "The filter was not kept and is being removed."
        : progress.save == .saving || progress.extensionState == .requested
          ? "Setting up the filter. If macOS asks whether Tiny Bouncer may filter network content,"
            + " click Allow."
          : "Checking where the filter stands…"
      return SetupAssistant(
        .install, heading, sentence, secondary: .openSettings, isWorking: true)
    }
  }

  /// Whether the errors of the steps the system can fail show on this screen.
  public var showsErrors: Bool { [.install, .approve, .keep].contains(step) }

  /// Whether the check of the network after a save shows on this screen.
  public var showsNetworkCheck: Bool { [.install, .keep, .mode].contains(step) }

  /// Whether the restart message for a stale connection name shows on this screen.
  public var showsStaleDoor: Bool { [.keep, .mode, .agent].contains(step) }
}
