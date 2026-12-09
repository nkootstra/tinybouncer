import ControlAPI

/// Who is calling the Control API, as the host that received the request decided it.
///
/// The host, such as the system extension's listener or the in-process fake, derives both from
/// the connection: the role from the caller's code signature and user, the identity from what it
/// verified and observed about the connecting process. A request has no say in either, and what a
/// client claims about itself in the envelope's `client` is not part of it. The service checks the
/// `role`, records `identity.name` on what the caller makes, such as a rule's `createdBy`, and the
/// whole identity in the audit log.
public struct Caller: Hashable, Sendable {
  public var role: CallerRole
  public var identity: CallerIdentity

  public init(role: CallerRole, identity: CallerIdentity) {
    self.role = role
    self.identity = identity
  }

  /// The short name rules and proposals record.
  public var name: String { identity.name }

  /// The caller as an audit entry records it, beside what it claimed in the request.
  func auditActor(claiming client: ClaimedClient?) -> AuditActor {
    AuditActor(identity: identity, role: role, claimedClient: client)
  }
}
