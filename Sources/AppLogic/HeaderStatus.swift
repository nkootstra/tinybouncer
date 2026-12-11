import ExtensionLogic

/// The short state in the window's one header line: a few words for the pill beside the name.
/// The longer sentence (`SetupProgress.headline`) stays on the Setup tab.
public struct HeaderPill: Equatable, Sendable {
  public let text: String

  public init(_ progress: SetupProgress) {
    if progress.update == .restartNeeded {
      text = "Restart needed"
    } else if case .updating = progress.update {
      text = "Updating"
    } else {
      text =
        switch progress.filter {
        case .on:
          switch progress.confirmation {
          case .counting: "Filter on, not kept yet"
          case .removing: "Removing filter"
          case .none, .kept: "Filter on"
          }
        case .off: "Filter off"
        case .notInstalled: progress.awaitsApproval ? "Needs approval" : "Not installed"
        case .unknown: "Checking"
        }
    }
  }
}

/// What the Setup tab says about this being a development build, and whether its rules are
/// enforced. The stage is the one the extension put on its latest flow record that was asked
/// about the rules (`PolicyOutcome.stage`); until the app has read recent flows it is unknown, and
/// the sentence then says only what is true of every development build.
public struct DevelopmentNote: Equatable, Sendable {
  public let sentence: String

  public init(stage: EnforcementStage?) {
    sentence =
      switch stage {
      case .enforce?:
        "Development build: rules are enforced; a deny rule drops the connections it matches."
      case .shadow?:
        "Development build: rules are only logged (shadow); the filter still drops only"
          + " example.com and its subdomains."
      case nil:
        "Development build: test builds may only log rules instead of enforcing them. Refresh"
          + " Recent Flows to see which this build does."
      }
  }

  /// The stage of the newest record that carries a rule outcome; nil when none does.
  public static func stage(in records: [FlowRecord]) -> EnforcementStage? {
    records.filter { $0.policy != nil }.max { $0.time < $1.time }?.policy?.stage
  }
}
