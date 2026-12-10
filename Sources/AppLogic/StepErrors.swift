/// The errors the app's status lines show: at most one per step, oldest first, each kept until a
/// later success makes it stale.
///
/// A success clears the error of its own step and of every step it supersedes
/// (`superseded(by:)`), so an error never stays on screen beside a result that contradicts it.
/// Starting a step clears nothing: the error stands until the step or a later one succeeds.
public struct StepErrors: Equatable, Sendable {
  /// What the app asks the system to do.
  public enum Step: CaseIterable, Equatable, Sendable {
    case activateExtension
    case deactivateExtension
    case lookUpExtension
    case enableFilter
    case removeFilter
    case readFilter
  }

  public struct Entry: Equatable, Sendable {
    public let step: Step
    public let message: String
  }

  public private(set) var entries: [Entry] = []

  public init() {}

  /// The messages to show, oldest first.
  public var messages: [String] { entries.map(\.message) }

  /// `step` failed; its message replaces an earlier one of the same step.
  public mutating func failed(_ step: Step, _ message: String) {
    entries.removeAll { $0.step == step }
    entries.append(Entry(step: step, message: message))
  }

  /// `step` succeeded; the errors it makes stale are cleared.
  public mutating func succeeded(_ step: Step) {
    let stale = Self.superseded(by: step)
    entries.removeAll { stale.contains($0.step) }
  }

  /// The steps whose errors a success of `step` makes stale, `step` included.
  ///
  /// - An activated or deactivated extension answers every earlier activation, deactivation and
  ///   look-up error: its state is known again.
  /// - A saved filter replaces the configuration an earlier save or removal failed on; a removed
  ///   one leaves nothing for either to be about.
  /// - Reading the extension's state or the filter's clears only that read's error.
  public static func superseded(by step: Step) -> Set<Step> {
    switch step {
    case .activateExtension, .deactivateExtension:
      [.activateExtension, .deactivateExtension, .lookUpExtension]
    case .lookUpExtension: [.lookUpExtension]
    case .enableFilter, .removeFilter: [.enableFilter, .removeFilter]
    case .readFilter: [.readFilter]
    }
  }
}

/// Why saving the filter configuration failed, from the error's domain and code alone.
public enum FilterSaveFailure: Equatable, Sendable {
  /// `NEFilterErrorDomain` code 5, `NEFilterManagerError.configurationPermissionDenied`, which the
  /// SDK documents only as "Operation permission denied".
  case permissionDenied
  case other(description: String)

  /// The value of `NEFilterErrorDomain`.
  public static let filterErrorDomain = "NEFilterErrorDomain"
  /// The raw value of `NEFilterManagerError.configurationPermissionDenied`.
  public static let permissionDeniedCode = 5

  public init(domain: String, code: Int, description: String) {
    self =
      domain == Self.filterErrorDomain && code == Self.permissionDeniedCode
      ? .permissionDenied : .other(description: description)
  }

  /// The sentence the app shows. A refused permission is guidance, not a failure: it is what the
  /// person sees after answering macOS that the app may not filter network content, and the app
  /// shows a Try again button beside it.
  public var sentence: String {
    switch self {
    case .permissionDenied:
      "macOS was told not to allow Tiny Bouncer to filter network content. Click Try again to"
        + " save the filter once more; if macOS asks again, click Allow."
    case .other(let description):
      StatusText.capped("Could not enable the filter: \(description)")
    }
  }
}
