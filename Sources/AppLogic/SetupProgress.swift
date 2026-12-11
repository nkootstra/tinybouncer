/// The steps of the first run as the app lists them, each pending, current, done or failed, from
/// what the app last learned about the extension, the filter configuration and the countdown.
///
/// Errors are not repeated here: a failed step says only that it failed, and the message stays in
/// the app's error lines (`StepErrors`), which `failed` is read from.
public struct SetupProgress: Equatable, Sendable {
  public enum Status: Equatable, Sendable {
    case pending, current, done, failed
  }

  public struct Step: Equatable, Sendable {
    public let title: String
    public let status: Status
    /// One sentence under the title, or nil.
    public let detail: String?

    public init(_ title: String, _ status: Status, _ detail: String? = nil) {
      self.title = title
      self.status = status
      self.detail = detail
    }
  }

  /// The system extension, as the last request or look-up reported it.
  public enum Extension: Equatable, Sendable {
    case unknown
    case notInstalled
    /// Activation was asked for and has not been answered.
    case requested
    case awaitingApproval
    case enabled(version: String?)
    /// Installed, but not turned on.
    case notEnabled
    case activatedAfterRestart
    case uninstalling
    case deactivatedAfterRestart

    /// What the system's look-up found: the enabled copy wins, then one awaiting approval, then
    /// one being uninstalled.
    public init(found: [Copy]) {
      if let active = found.first(where: \.isEnabled) {
        self = .enabled(version: StatusText.capped(active.version, limit: 60))
      } else if found.contains(where: \.isAwaitingUserApproval) {
        self = .awaitingApproval
      } else if found.contains(where: \.isUninstalling) {
        self = .uninstalling
      } else {
        self = found.isEmpty ? .notInstalled : .notEnabled
      }
    }
  }

  /// One installed copy of the extension, as the system's look-up describes it.
  public struct Copy: Equatable, Sendable {
    public var version: String
    public var isEnabled: Bool
    public var isAwaitingUserApproval: Bool
    public var isUninstalling: Bool

    public init(
      version: String, isEnabled: Bool, isAwaitingUserApproval: Bool, isUninstalling: Bool
    ) {
      self.version = version
      self.isEnabled = isEnabled
      self.isAwaitingUserApproval = isAwaitingUserApproval
      self.isUninstalling = isUninstalling
    }
  }

  /// Whether `found` has an enabled copy and an older one waiting to be uninstalled.
  public static func olderCopyWaiting(in found: [Copy]) -> Bool {
    found.contains(where: \.isEnabled) && found.contains { !$0.isEnabled && $0.isUninstalling }
  }

  /// The filter configuration, as last read.
  public enum Filter: Equatable, Sendable {
    case unknown, notInstalled, off, on
  }

  /// The last attempt to save the filter configuration.
  public enum Save: Equatable, Sendable {
    case none
    case saving
    /// macOS did not allow the app to filter network content (`FilterSaveFailure.permissionDenied`).
    case denied
  }

  /// The countdown after a save.
  public enum Confirmation: Equatable, Sendable {
    case none
    case counting(secondsLeft: Int)
    case kept
    /// Not kept, or not kept in an earlier run: the filter is being removed.
    case removing
  }

  /// Replacing an active extension with a build of another version.
  public enum Update: Equatable, Sendable {
    case none
    /// macOS is replacing version `from` with `to`.
    case updating(from: String, to: String)
    /// The replacement finishes at the next restart.
    case restartNeeded

    /// The activation that replaced the extension finished.
    public func finished(afterRestart: Bool) -> Update {
      guard case .updating = self else { return self }
      return afterRestart ? .restartNeeded : .none
    }

    /// The activation that was replacing the extension failed; the old version stays.
    public func failed() -> Update {
      if case .updating = self { .none } else { self }
    }

    public var sentence: String? {
      switch self {
      case .none:
        nil
      case .updating(let from, let to):
        StatusText.capped("Updating the filter… (version \(from) to \(to))")
      case .restartNeeded:
        "Restart the Mac to finish updating the filter."
      }
    }
  }

  public var extensionState: Extension
  public var filter: Filter
  public var save: Save
  public var confirmation: Confirmation
  public var update: Update
  /// The steps whose error lines are showing.
  public var failed: Set<StepErrors.Step>
  /// Whether the look-up found an older copy still waiting to be uninstalled beside the enabled
  /// one, as after a replacement whose clean-up macOS leaves to the next restart.
  public var olderCopyWaiting: Bool

  public init(
    extensionState: Extension = .unknown, filter: Filter = .unknown, save: Save = .none,
    confirmation: Confirmation = .none, update: Update = .none,
    failed: Set<StepErrors.Step> = [], olderCopyWaiting: Bool = false
  ) {
    self.olderCopyWaiting = olderCopyWaiting
    self.update = update
    self.extensionState = extensionState
    self.filter = filter
    self.save = save
    self.confirmation = confirmation
    self.failed = failed
  }

  public static let extensionTitle = "Extension approved"
  public static let allowedTitle = "Filtering allowed"
  public static let filterTitle = "Filter on"
  public static let keptTitle = "Filter kept"

  /// Where macOS 27 puts the switch: not in the list at the top of the page, but in the sheet
  /// behind the info button next to Network Extensions, under Extensions at the bottom.
  public static let approvalSentence =
    "In System Settings > General > Login Items & Extensions, scroll to Extensions at the bottom,"
    + " click the info button next to Network Extensions and turn on Tiny Bouncer."

  public var steps: [Step] {
    [extensionStep, allowedStep, filterStep, keptStep]
  }

  /// Whether the extension waits for the person to turn it on in System Settings.
  public var awaitsApproval: Bool { extensionState == .awaitingApproval }

  /// Whether to offer Try again: macOS was told not to allow filtering, and no save is under way.
  public var offersTryAgain: Bool { save == .denied && !filterIsSaved }

  private var extensionIsEnabled: Bool {
    if case .enabled = extensionState { true } else { false }
  }

  private var filterIsSaved: Bool { filter == .on || filter == .off }

  private var extensionStep: Step {
    let title = Self.extensionTitle
    if let sentence = update.sentence {
      // A new version may need approval too; its directions stay in view.
      let detail = awaitsApproval ? sentence + " " + Self.approvalSentence : sentence
      return Step(title, .current, detail)
    }
    switch extensionState {
    case .enabled(let version):
      return Step(title, .done, version.map { "Version \($0)." })
    case _ where failed.contains(.activateExtension):
      return Step(title, .failed)
    case .awaitingApproval:
      return Step(title, .current, Self.approvalSentence)
    case .requested:
      return Step(title, .current, "Asked macOS to activate the extension.")
    case .activatedAfterRestart:
      return Step(title, .current, "Restart the Mac to finish activating the extension.")
    case .notEnabled:
      return Step(title, .failed, "Installed, but not turned on. " + Self.approvalSentence)
    case .uninstalling:
      return Step(title, .pending, "Being uninstalled.")
    case .deactivatedAfterRestart:
      return Step(title, .pending, "Removed after the next restart.")
    case .unknown, .notInstalled:
      return Step(title, .pending)
    }
  }

  private var allowedStep: Step {
    let title = Self.allowedTitle
    if filterIsSaved { return Step(title, .done) }
    if save == .denied { return Step(title, .failed, FilterSaveFailure.permissionDenied.sentence) }
    if save == .saving || (extensionIsEnabled && filter == .notInstalled) {
      return Step(title, .current, Self.allowSentence)
    }
    return Step(title, .pending, Self.allowSentence)
  }

  /// Said before the first save, so the alert macOS shows then is expected.
  public static let allowSentence =
    "macOS will ask whether Tiny Bouncer may filter network content. Click Allow."

  private var filterStep: Step {
    let title = Self.filterTitle
    if filter == .on { return Step(title, .done) }
    if failed.contains(.enableFilter) { return Step(title, .failed) }
    if filter == .off {
      return Step(title, .failed, "Turned off in System Settings > Network > Filters.")
    }
    return Step(title, .pending)
  }

  private var keptStep: Step {
    let title = Self.keptTitle
    switch confirmation {
    case .counting:
      // The countdown box beside the list shows the seconds and the button.
      return Step(title, .current)
    case .kept:
      return Step(title, .done)
    case .removing:
      return Step(title, .failed, "Not kept; the filter is being removed.")
    case .none:
      // An unconfirmed filter from an earlier run is removed at launch, so one that is on now
      // was kept.
      return Step(title, filter == .on ? .done : .pending)
    }
  }
}
