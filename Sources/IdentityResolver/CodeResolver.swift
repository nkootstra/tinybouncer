#if os(macOS)
  import Foundation
  import Identity
  import Security
  import TinyBouncerCore

  /// Finds the code a process runs, from its audit token, with the Security framework.
  ///
  /// A lookup tries the `LookupPath`s `LookupPath.order(verifying:)` gives, and takes the answer of
  /// the first that `LookupPath.settles` it. Along each path it reads nothing about the code before
  /// the second step succeeds. On the `disk` path:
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
  /// The `dynamic` path adds `kSecGuestAttributeDynamicCode`, so that step 1 reads the signature
  /// the kernel loaded with the code (`CS_OPS_BLOB`) instead of opening the file, and gives
  /// `.kernelSignature`:
  ///
  /// - Every question to the kernel (the signature, its code directory hash, its status bits)
  ///   carries the audit token, which the kernel refuses once the pid version no longer matches.
  /// - Step 2 checks that the kernel still counts the code valid (or a debugger is attached), that
  ///   the hash of the code directory in that signature is the one the kernel enforces for every
  ///   page it loads, and the signature's CMS and certificate chain over that code directory. Its
  ///   special slots are checked against their hashes too; the Info.plist among them comes from
  ///   the system's code-signing helper service, which reads it from the bundle, and a sandbox that
  ///   refuses that service fails the step with `errSecCSNoSuchCode` (-67065). As on the `disk`
  ///   path at `.kernelOnly`, nothing hashes the executable's file; here nothing reads its
  ///   signature either.
  /// - Steps 3 and 4 read that same signature: the signing id, team id, code directory hash and
  ///   anchor come from it. The executable path is the kernel's for the token, shown only.
  /// - The system falls back to the file by itself when it cannot read the kernel's copy; step 1
  ///   then refuses the answer, with no status, and the `disk` path is tried instead.
  ///
  /// Every check passes `noNetworkAccess`, so none waits for the network (it gives up online
  /// revocation and notarization checks), and none prompts. Nothing reads the process's arguments
  /// or environment, and nothing uses the Info.plist's contents. The executable path is shown,
  /// never used to decide.
  ///
  /// `resolve` answers from a `SharedIdentityCache` keyed by the token's pid and pid version, so it
  /// is safe to call from many flows at once, a second flow from the same process image does no
  /// Security framework work, and a new image (after `exec` or pid reuse) is always looked up.
  /// Copies share the cache.
  ///
  /// `resolveTraced` and `lookUpTraced` also say, for each path tried, how long each step took and
  /// which one failed, as a `LookupTrace` for the log.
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

    /// As `resolve`, with the trace of each path the lookup tried, in order, or nil when the cache
    /// answered.
    public func resolveTraced(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> (resolution: Resolution, attempts: [LookupTrace]?) {
      var attempts: [LookupTrace]?
      let resolution = cache.resolution(for: token.fields.image, verifying: verification) {
        let found = Self.lookUpTraced(token, verifying: verification)
        attempts = found.attempts
        return found.resolution
      }
      return (resolution, attempts)
    }

    /// What the cache already holds for `token` at `verification`, or nil; never looks up.
    public func cached(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> Resolution? {
      cache.cachedResolution(for: token.fields.image, verifying: verification)
    }

    /// Looks up the code `token` names, with no cache.
    ///
    /// `verification` is how far to check: `.kernelOnly` and `.kernelSignature` stop after the
    /// dynamic check and give `.kernelSignature` when the kernel's copy of the signature answered,
    /// `.kernelOnly` when the file's did; `.validatedOnDisk` reads only the file and also hashes
    /// the executable. Asked for `.validatedOnDisk`, the answer is still `.kernelOnly` when the
    /// executable could not be read for that last step.
    ///
    /// A process that exited, or a token whose pid now names another image, gives `.gone`; only
    /// the `disk` path says so, from the kernel's answer for the token, before it opens any file.
    /// Other failures give `.failed` with the issue that fits, or `.lookupFailed` with the status
    /// the system reported.
    public static func lookUp(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> Resolution {
      lookUpTraced(token, verifying: verification).resolution
    }

    /// As `lookUp`, with a trace of each path tried, in order: the last one gave the answer, and
    /// each one before it stopped where the lookup fell back.
    public static func lookUpTraced(
      _ token: AuditToken, verifying verification: Resolution.Verification = .kernelOnly
    ) -> (resolution: Resolution, attempts: [LookupTrace]) {
      var attempts: [LookupTrace] = []
      var resolution = Resolution.gone
      for path in LookupPath.order(verifying: verification) {
        var trace = LookupTrace(path: path)
        resolution =
          switch path {
          case .dynamic: lookUpInTheKernel(token, &trace)
          case .disk: lookUpOnDisk(token, verification, &trace)
          }
        attempts.append(trace)
        if path.settles(resolution) { break }
      }
      return (resolution, attempts)
    }

    /// The `dynamic` path: the signature the kernel holds.
    private static func lookUpInTheKernel(_ token: AuditToken, _ trace: inout LookupTrace)
      -> Resolution
    {
      var found: SecCode?
      let attributes: [CFString: Any] = [
        kSecGuestAttributeAudit: token.data, kSecGuestAttributeDynamicCode: true,
      ]
      let status = timed(.guest, &trace) { () -> OSStatus? in
        let status = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &found)
        guard status == errSecSuccess, let code = found else { return status }
        // When the system cannot read the kernel's copy it opens the file instead and returns no
        // error; only the format tells.
        var copied: CFDictionary?
        let read = SecCodeCopySigningInformation(staticView(of: code), [], &copied)
        guard read == errSecSuccess else { return read }
        let format = (copied as? [String: Any])?[kSecCodeInfoFormat as String] as? String
        return format == kernelCopyFormat ? errSecSuccess : nil
      }
      guard let status else {
        // The system read the file instead, which the `disk` path does and says so.
        return LookupFailure(status: errSecCSUnsupportedGuestAttributes, at: .guest, refused: true)
          .stop(&trace)
      }
      guard status == errSecSuccess, let code = found else {
        return LookupFailure(status: status, at: .guest).stop(&trace)
      }
      switch checkedIdentity(of: code, &trace) {
      case .success(var identity):
        // Code signing gives the path by pid alone; the token's names this image.
        identity.executablePath = try? token.executablePath().get()
        return .resolved(identity, .kernelSignature)
      case .failure(let failure)
      where failure.stopped.status == errSecCSInfoPlistFailed:
        // The helper reads the Info.plist from the bundle on disk now, which an update may have
        // replaced while the code runs: that says nothing against the running code, so the file's
        // lookup decides.
        return LookupFailure(failure, resolution: .failed(.changedOnDisk)).stop(&trace)
      case .failure(let failure):
        return failure.stop(&trace)
      }
    }

    /// The format code signing names a signature read from the kernel by (`PidDiskRep`).
    private static let kernelCopyFormat = "pid diskrep"

    /// The `disk` path: the signature in the executable's file.
    private static func lookUpOnDisk(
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
      switch checkedIdentity(of: code, &trace) {
      case .success(let identity):
        guard verification == .validatedOnDisk else { return .resolved(identity, .kernelOnly) }
        return checkedOnDisk(code, identity, &trace)
      case .failure(let failure):
        return failure.stop(&trace)
      }
    }

    /// The identity of `code`, once the dynamic check passes.
    private static func checkedIdentity(of code: SecCode, _ trace: inout LookupTrace)
      -> Result<CodeIdentity, LookupFailure>
    {
      let checked = timed(.validity, &trace) { SecCodeCheckValidity(code, checkFlags, nil) }
      guard checked == errSecSuccess else {
        return .failure(LookupFailure(status: checked, at: .validity))
      }
      return signedIdentity(of: code, &trace)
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

    /// `failure`'s step and status, standing for `resolution` instead.
    init(_ failure: LookupFailure, resolution: Resolution) {
      self.resolution = resolution
      stopped = failure.stopped
    }

    /// The resolution, after recording in `trace` where the lookup stopped.
    func stop(_ trace: inout LookupTrace) -> Resolution {
      trace.stop = stopped
      return resolution
    }
  }
#endif
