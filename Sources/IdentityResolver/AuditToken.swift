#if os(macOS)
  import Darwin
  import Foundation
  import Identity

  /// A kernel audit token: who a process is to the kernel, naming one process image.
  ///
  /// The only input the resolver takes. A pid alone is never enough: the kernel reuses pids, and
  /// the token's pid version changes on every `exec`, so a token cannot come to name a later
  /// program.
  public struct AuditToken: Sendable {
    public var rawValue: audit_token_t

    public init(_ rawValue: audit_token_t) {
      self.rawValue = rawValue
    }

    /// The token in `data`, as `NEFilterFlow.sourceAppAuditToken` and XPC give it. Fails unless
    /// `data` holds exactly one `audit_token_t`.
    public init?(_ data: Data) {
      guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
      var rawValue = audit_token_t()
      withUnsafeMutableBytes(of: &rawValue) { _ = data.copyBytes(to: $0) }
      self.rawValue = rawValue
    }

    /// The token's bytes, as the Security framework takes them.
    public var data: Data {
      withUnsafeBytes(of: rawValue) { Data($0) }
    }

    /// The values the token carries, read with libbsm's accessors rather than by offset: the
    /// token's layout is not public.
    public var fields: AuditTokenFields {
      AuditTokenFields(
        pid: audit_token_to_pid(rawValue), pidVersion: audit_token_to_pidversion(rawValue),
        effectiveUserID: audit_token_to_euid(rawValue), realUserID: audit_token_to_ruid(rawValue),
        effectiveGroupID: audit_token_to_egid(rawValue),
        realGroupID: audit_token_to_rgid(rawValue), auditUserID: audit_token_to_auid(rawValue),
        auditSessionID: audit_token_to_asid(rawValue))
    }
  }
#endif
