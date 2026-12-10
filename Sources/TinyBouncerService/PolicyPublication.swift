import ControlAPI
import TinyBouncerCore

/// What the filter decides each connection from, as `PolicyService` hands it out: the rules in
/// force with the mode and the filter state, and whether the store could be read.
///
/// The filter reads it without waiting on the service: the service passes a new value to its
/// `publish` callback at start and after each committed change to the rules, the mode or the
/// filter, and the host keeps the latest one where the flow path reads it.
public struct PolicyPublication: Sendable {
  /// The rules in force, the mode and the filter state; its `generation` counts up from 0 with
  /// each publication of one service.
  public let snapshot: PolicySnapshot
  /// Why the store could not be loaded; set, the service runs degraded and `snapshot` holds no
  /// rules, so it says nothing about what a person wants.
  public let storeIssue: StoreIssue?

  public init(snapshot: PolicySnapshot, storeIssue: StoreIssue?) {
    self.snapshot = snapshot
    self.storeIssue = storeIssue
  }
}
