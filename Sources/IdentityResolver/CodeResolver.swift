#if os(macOS)
  import Foundation
  import Identity
  import Security
  import TinyBouncerCore

  /// Finds the code a process runs, from its audit token, with the Security framework.
  ///
  /// A lookup takes these steps, and reads nothing about the code before the second succeeds:
  ///
  /// 1. `SecCodeCopyGuestWithAttributes` with the token (`kSecGuestAttributeAudit`) asks the kernel
  ///    for the process image. A token whose pid version no longer matches finds nothing. Asked of
  ///    the kernel with no host, it also finds the executable by its path and opens it, so a
  ///    sandbox that may not read the file fails here, with `EPERM` (100001).
  /// 2. `SecCodeCheckValidity` checks the code dynamically: the kernel still counts it valid, its
  ///    code directory hash matches the code directory signed on disk, and that signature and its
  ///    certificate chain hold. This reads the signature from the executable's file, but does not
  ///    hash the executable.
  /// 3. `SecCodeCopySigningInformation` gives the signing id, team id, code directory hash, flags
  ///    and the kernel's status bits. Read before step 2 succeeds, these would describe whatever
  ///    file is at the path now, not the running code.
  /// 4. Code-signing requirements decide the anchor (see `SigningAnchor`).
  /// 5. Only for `.validatedOnDisk`: `SecStaticCodeCheckValidity` hashes the main executable on
  ///    disk against that code directory. It costs time in proportion to the executable's size and
  ///    leaves bundle resources and nested code unchecked.
  ///
  /// Every check passes `noNetworkAccess`, so none waits for the network (it gives up online
  /// revocation and notarization checks), and none prompts. Nothing reads the process's arguments
  /// or environment. The executable path is the one code signing reports; it is shown, never used
  /// to decide.
  ///
  /// `resolve` answers from a `SharedIdentityCache` keyed by the token's pid and pid version, so it
  /// is safe to call from many flows at once, a second flow from the same process image does no
  /// Security framework work, and a new image (after `exec` or pid reuse) is always looked up.
  /// Copies share the cache.
  ///
  /// `resolveTraced` and `lookUpTraced` also say how long each step took and which one failed, as
  /// a `LookupTrace` for the log.
  public struct CodeResolver: Sendable {
    private let cache: SharedIdentityCache

    /// `imageCapacity` is how many process images to remember; the least recently used goes first.
    public init(imageCapacity: Int = 1024) {
      cache = SharedIdentityCache(imageCapacity: imageCapacity)
    }

    /// The code `token` names, checked at least as far as `verification`, from the cache when it
    /// has an answer. See `lookUp(_:verifying:)` for the answers and `SharedIdentityCache` for
    /// which are kept.
    public func resolve(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> Resolution {
      cache.resolution(for: token.fields.image, verifying: verification) {
        Self.lookUp(token, verifying: verification)
      }
    }

    /// As `resolve`, with the trace of the lookup it made, or nil when the cache answered.
    public func resolveTraced(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> (resolution: Resolution, trace: LookupTrace?) {
      var trace: LookupTrace?
      let resolution = cache.resolution(for: token.fields.image, verifying: verification) {
        let found = Self.lookUpTraced(token, verifying: verification)
        trace = found.trace
        return found.resolution
      }
      return (resolution, trace)
    }

    /// What the cache already holds for `token` at `verification`, or nil; never looks up.
    public func cached(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> Resolution? {
      cache.cachedResolution(for: token.fields.image, verifying: verification)
    }

    /// Looks up the code `token` names, with no cache.
    ///
    /// `verification` is how far to check: `.kernelOnly` stops after the dynamic check, and
    /// `.validatedOnDisk` also hashes the executable on disk. Asked for `.validatedOnDisk`, the
    /// answer is still `.kernelOnly` when the executable could not be read for that last step.
    ///
    /// A process that exited, or a token whose pid now names another image, gives `.gone`. Other
    /// failures give `.failed` with the issue that fits, or `.lookupFailed` with the status the
    /// system reported.
    public static func lookUp(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> Resolution {
      lookUpTraced(token, verifying: verification).resolution
    }

    /// As `lookUp`, with the time each step took and the step that failed.
    public static func lookUpTraced(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> (resolution: Resolution, trace: LookupTrace) {
      var trace = LookupTrace(path: .disk)
      let resolution = lookUp(token, verification, &trace)
      return (resolution, trace)
    }

    private static func lookUp(
      _ token: AuditToken, _ verification: Resolution.Verification, _ trace: inout LookupTrace
    ) -> Resolution {
      var found: SecCode?
      let attributes = [kSecGuestAttributeAudit: token.data] as CFDictionary
      let status = timed(.guest, &trace) {
        SecCodeCopyGuestWithAttributes(nil, attributes, [], &found)
      }
      guard status == errSecSuccess, let code = found else {
        return LookupFailure(status: status, at: .guest).stop(&trace)
      }

      let checked = timed(.validity, &trace) { SecCodeCheckValidity(code, checkFlags, nil) }
      guard checked == errSecSuccess else {
        return LookupFailure(status: checked, at: .validity).stop(&trace)
      }

      let identity: CodeIdentity
      switch signedIdentity(of: code, &trace) {
      case .success(let signed): identity = signed
      case .failure(let failure): return failure.stop(&trace)
      }
      guard verification == .validatedOnDisk else { return .resolved(identity, .kernelOnly) }
      return checkedOnDisk(code, identity, &trace)
    }

    /// The result of `body`, with the time it took recorded under `step`.
    private static func timed<Value>(
      _ step: LookupStep, _ trace: inout LookupTrace, _ body: () -> Value
    ) -> Value {
      let clock = ContinuousClock()
      let start = clock.now
      let value = body()
      let (seconds, attoseconds) = start.duration(to: clock.now).components
      trace.record(step, microseconds: seconds * 1_000_000 + attoseconds / 1_000_000_000_000)
      return value
    }

    /// Never waits for the network: no online revocation or notarization check.
    private static let checkFlags = SecCSFlags.noNetworkAccess

    /// The identity of `code`, which passed the dynamic check.
    private static func signedIdentity(
      of code: SecCode, _ trace: inout LookupTrace
    ) -> Result<CodeIdentity, LookupFailure> {
      var copied: CFDictionary?
      let status = timed(.info, &trace) {
        SecCodeCopySigningInformation(
          staticView(of: code),
          SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation), &copied)
      }
      guard status == errSecSuccess, let info = copied as? [String: Any] else {
        return .failure(LookupFailure(status: status, at: .info))
      }
      // Signed code always has these; missing ones mean the answer cannot be trusted.
      guard let signingID = info[kSecCodeInfoIdentifier as String] as? String,
        let unique = info[kSecCodeInfoUnique as String] as? Data,
        let cdhash = CDHash(bytes: unique),
        let flagBits = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
        let statusBits = (info[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value
      else {
        return .failure(
          LookupFailure(status: errSecCSHostProtocolInvalidAttribute, at: .info, refused: true))
      }
      let flags = SecCodeSignatureFlags(rawValue: flagBits)
      let running = SecCodeStatus(rawValue: statusBits)
      let debugged = running.contains(.debugged)
      // The dynamic check lets invalid code through when a debugger caused it; `debugged` says so.
      guard running.contains(.valid) || debugged else {
        return .failure(LookupFailure(issue: .signatureInvalid, at: .info))
      }
      let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
      do {
        return .success(
          CodeIdentity(
            anchor: try anchor(of: code, flags: flags, teamID: teamID, &trace),
            signingID: signingID,
            teamID: teamID, cdhash: cdhash, hardenedRuntime: flags.contains(.runtime),
            platformBinary: running.contains(.platform), debugged: debugged,
            executablePath: (info[kSecCodeInfoMainExecutable as String] as? URL)?.path))
      } catch {
        return .failure(error)
      }
    }

    /// Who vouches for the signature of `code`, decided by requirements rather than by reading
    /// certificates: `anchor apple` for Apple's own code, then the certificate kinds Apple documents
    /// under `anchor apple generic`. Code no Apple root vouches for, and Apple-issued kinds not
    /// recognized here, are named by their hash only, as `.adHoc`. TestFlight and enterprise are
    /// not told apart.
    private static func anchor(
      of code: SecCode, flags: SecCodeSignatureFlags, teamID: String?,
      _ trace: inout LookupTrace
    ) throws(LookupFailure) -> SigningAnchor {
      if flags.contains(.adhoc) { return .adHoc }
      if try satisfies(code, "anchor apple", &trace) { return .platform }
      guard try satisfies(code, "anchor apple generic", &trace) else { return .adHoc }
      // A team id that `CodeID` refuses names nothing; the hash still does. `isValidTeamID` allows
      // only letters and digits, so the team id is safe inside a requirement below.
      guard let teamID, CodeID.isValidTeamID(teamID) else { return .adHoc }
      for kind in teamCertificates
      where try satisfies(code, "anchor apple generic and \(kind.certificates)", &trace) {
        // Under a developer's own certificate, the team id from the code directory must be the
        // certificate's. Apple re-signs App Store apps with its own, which carries another.
        guard kind.leafIsTheTeams else { return kind.anchor }
        let sameTeam = "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
        return try satisfies(code, sameTeam, &trace) ? kind.anchor : .adHoc
      }
      return .adHoc
    }

    /// The certificate kinds that tell team anchors apart, in the order they are tried: the Mac
    /// App Store's signing certificate, Developer ID (its intermediate and its leaf), and the
    /// Apple Worldwide Developer Relations intermediate that issues development certificates. The
    /// order matters: Mac App Store apps have that intermediate too.
    private static let teamCertificates:
      [(anchor: SigningAnchor, certificates: String, leafIsTheTeams: Bool)] = [
        (.appStore, "certificate leaf[field.1.2.840.113635.100.6.1.9] exists", false),
        (
          .developerID,
          "certificate 1[field.1.2.840.113635.100.6.2.6] exists"
            + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
          true
        ),
        (.development, "certificate 1[field.1.2.840.113635.100.6.2.1] exists", true),
      ]

    /// Whether `code` satisfies `requirement`. Throws when the check could not be made, such as
    /// when the process exited meanwhile, so that is never taken for a requirement not met.
    private static func satisfies(
      _ code: SecCode, _ requirement: String, _ trace: inout LookupTrace
    ) throws(LookupFailure) -> Bool {
      var compiled: SecRequirement?
      let created = SecRequirementCreateWithString(requirement as CFString, [], &compiled)
      guard created == errSecSuccess, let compiled else {
        throw LookupFailure(status: created, at: .anchor)
      }
      switch timed(.anchor, &trace, { SecCodeCheckValidity(code, checkFlags, compiled) }) {
      case errSecSuccess: return true
      case errSecCSReqFailed: return false
      case let status: throw LookupFailure(status: status, at: .anchor)
      }
    }

    /// `identity`, if the main executable on disk hashes to its code directory.
    private static func checkedOnDisk(
      _ code: SecCode, _ identity: CodeIdentity, _ trace: inout LookupTrace
    ) -> Resolution {
      let status = timed(.onDisk, &trace) { () -> OSStatus in
        var found: SecStaticCode?
        let copied = SecCodeCopyStaticCode(code, [], &found)
        guard copied == errSecSuccess, let staticCode = found else { return copied }
        return SecStaticCodeCheckValidity(
          staticCode, checkFlags.union(SecCSFlags(rawValue: kSecCSDoNotValidateResources)), nil)
      }
      if status == errSecSuccess { return .resolved(identity, .validatedOnDisk) }
      trace.stop = LookupTrace.Stop(step: .onDisk, status: status)
      switch failure(status) {
      case .failed(.executableUnreadable): return .resolved(identity, .kernelOnly)
      // The executable's pages no longer hash to the code directory the kernel enforces.
      case .failed(.signatureInvalid): return .failed(.changedOnDisk)
      case let failure: return failure
      }
    }

    /// The resolution an error from the Security framework stands for.
    fileprivate static func failure(_ status: OSStatus) -> Resolution {
      switch status {
      case errSecCSNoSuchCode, unixError(ESRCH): .gone
      case errSecCSStaticCodeChanged: .failed(.changedOnDisk)
      case errSecCSUnsigned: .failed(.unsigned)
      case errSecCSSignatureFailed, errSecCSSignatureInvalid, errSecCSSignatureUnsupported,
        errSecCSSignatureUntrusted, errSecCSGuestInvalid, errSecCSInfoPlistFailed,
        errSecCSBadTeamIdentifier, errSecCSInvalidTeamIdentifier:
        .failed(.signatureInvalid)
      // Not EPERM: that is how a sandbox refusal looks, and it keeps its own status.
      case errSecCSSignatureNotVerifiable, errSecCSStaticCodeNotFound, unixError(ENOENT),
        unixError(EACCES), unixError(EIO):
        .failed(.executableUnreadable)
      default: .failed(.lookupFailed(status: status))
      }
    }

    /// Code signing reports a POSIX error as 100000 plus `errno`.
    private static func unixError(_ code: Int32) -> OSStatus { 100_000 + code }

    /// The same object seen as static code, as the C API allows for any function that takes one.
    private static func staticView(of code: SecCode) -> SecStaticCode {
      unsafeBitCast(code, to: SecStaticCode.self)
    }
  }

  /// Why a lookup stopped, as the resolution it gives, and the step and status that stopped it.
  private struct LookupFailure: Error {
    let resolution: Resolution
    let stopped: LookupTrace.Stop

    /// `refused`: the call succeeded and its answer was refused, so `status` is not the system's.
    init(status: OSStatus, at step: LookupStep, refused: Bool = false) {
      resolution = CodeResolver.failure(status)
      stopped = LookupTrace.Stop(step: step, status: refused ? nil : status)
    }

    init(issue: IdentityIssue, at step: LookupStep) {
      resolution = .failed(issue)
      stopped = LookupTrace.Stop(step: step, status: nil)
    }

    /// The resolution, after recording in `trace` where the lookup stopped.
    func stop(_ trace: inout LookupTrace) -> Resolution {
      trace.stop = stopped
      return resolution
    }
  }
#endif
