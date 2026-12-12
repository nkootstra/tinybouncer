import ExtensionLogic

/// The short state in the window's one header line: a few words for the pill beside the name.
/// The longer sentence (`SetupProgress.headline`) stays on the Setup tab.
public struct HeaderPill: Equatable, Sendable {
  public let text: String
  /// What to do about it, for the pill's tooltip; nil when the state needs nothing.
  public let hint: String?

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
    hint =
      switch text {
      case "Restart needed": "Restart the Mac to finish the update."
      case "Needs approval": "Open System Settings to approve the extension."
      case "Not installed", "Filter off": "Install the filter from the Actions menu."
      case "Filter on, not kept yet": "Choose Keep Filter before the countdown ends."
      default: nil
      }
  }
}

/// What the Setup tab says about this being a development build, and whether its rules are
/// enforced. The stage is the one the extension put on its latest flow record that was asked
/// about the rules (`PolicyOutcome.stage`). It is only said when the app is connected to the
/// extension and has read such a record since connecting (`StageReading`); otherwise the sentence
/// says that it is not known, and never guesses shadow or enforce.
public struct DevelopmentNote: Equatable, Sendable {
  public let sentence: String

  public init(stage: EnforcementStage?, connection: ConnectionState) {
    sentence =
      switch connection.isConnected ? stage : nil {
      case .enforce?:
        "Development build: rules are enforced; a deny rule drops the connections it matches."
      case .shadow?:
        "Development build: rules are only logged (shadow); the filter still drops only"
          + " example.com and its subdomains."
      case nil:
        connection.isConnected
          ? "Development build: whether this build blocks or only logs rules is not known yet."
            + " Refresh Recent Flows to see which."
          : "Development build: whether this build blocks or only logs rules is not known until"
            + " the app reaches the extension."
      }
  }

  /// The stage of the newest record that carries a rule outcome; nil when none does.
  public static func stage(in records: [FlowRecord]) -> EnforcementStage? {
    records.filter { $0.policy != nil }.max { $0.time < $1.time }?.policy?.stage
  }
}

/// The stage the app has read from the extension since it last connected. A stage read from an
/// earlier connection is forgotten the moment the app is not connected, since the extension may
/// have been replaced meanwhile.
public struct StageReading: Equatable, Sendable {
  public private(set) var stage: EnforcementStage?

  public init() {}

  /// The connection state changed; anything but connected forgets the stage.
  public mutating func connectionChanged(to connection: ConnectionState) {
    if !connection.isConnected { stage = nil }
  }

  /// Flow records were read; a read with no rule outcome keeps what was known.
  public mutating func read(_ records: [FlowRecord]) {
    stage = DevelopmentNote.stage(in: records) ?? stage
  }
}
