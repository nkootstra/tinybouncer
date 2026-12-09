import ControlAPI
import TinyBouncerCore

/// Everything the policy service answers from: the rules and what the firewall is doing.
///
/// It holds what a `PolicySnapshot` is made from (the rules, active profile, mode and filter) and
/// not a snapshot itself, which keeps only the rules in force while `listRules` answers with all of
/// them. Held in memory for now; the rules store will load it from disk without changing how the
/// service handles requests.
public struct PolicyState: Hashable, Sendable {
  public var rules: [Rule]
  public var filter: FilterState
  public var mode: OperationMode
  /// The profile whose rules apply next to the rules for every profile; nil when none is active.
  public var activeProfile: String?
  public var extensionHealth: ExtensionHealth
  /// The Tiny Bouncer release the service reports, such as `0.1.0`.
  public var productVersion: String

  public init(
    rules: [Rule],
    filter: FilterState,
    mode: OperationMode,
    activeProfile: String? = nil,
    extensionHealth: ExtensionHealth,
    productVersion: String
  ) {
    self.rules = rules
    self.filter = filter
    self.mode = mode
    self.activeProfile = activeProfile
    self.extensionHealth = extensionHealth
    self.productVersion = productVersion
  }
}
