import ControlAPI

/// Who is calling the Control API, as the host that received the request decided it.
///
/// The host, such as the system extension's XPC listener or the in-process fake, derives both from
/// the caller's code signature and user; a request has no say in either. The service checks the
/// `role` and records the `name` on what the caller makes, such as a rule's `createdBy`.
public struct Caller: Hashable, Sendable {
  public var role: CallerRole
  /// A short name for the caller, such as `cli` or an agent's name.
  public var name: String

  public init(role: CallerRole, name: String) {
    self.role = role
    self.name = name
  }
}
