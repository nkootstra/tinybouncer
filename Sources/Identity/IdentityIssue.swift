import TinyBouncerCore

/// What looking a process up gave.
public enum Resolution: Hashable, Sendable {
  /// The process's code identity, and how far it was checked.
  case resolved(CodeIdentity, Verification)
  /// The process exited, or its pid now names another process image, before the lookup finished.
  case gone
  /// The lookup found the process but could not give an identity to trust.
  case failed(IdentityIssue)

  /// How far a resolved identity was checked, which bounds what an audit entry or an alert may
  /// claim about it.
  ///
  /// As a request, `kernelOnly` and `kernelSignature` both ask for a lookup that stops at the
  /// kernel's check, and either may answer it; `validatedOnDisk` asks for the file to be hashed.
  public enum Verification: Hashable, Sendable {
    /// As `kernelOnly`, and the main executable on disk was hashed against that code directory and
    /// matched. An audit entry or alert may say the code is signed by the identity shown and that
    /// the executable on disk is that code. Bundle resources and nested code were not checked.
    case validatedOnDisk
    /// The kernel counts the running code valid, its code directory hash matches the code
    /// directory signed in the executable's file, and that signature holds; the executable itself
    /// was not hashed, because the caller did not ask for it or the file could not be read for it.
    /// An audit entry or alert may say the running process carries this identity, and must not say
    /// the file on disk is that code or was checked: a file changed in place still passes.
    case kernelOnly
    /// The kernel counts the running code valid, and the signature it loaded with the code, read
    /// back from the kernel rather than from the file, holds and has the code directory hash the
    /// kernel enforces. Nothing was read from the executable's file: neither its signature nor its
    /// contents. An audit entry or alert may say the running process carries this identity, and
    /// must say nothing about the file on disk.
    case kernelSignature
  }
}

/// Something about a process's code identity that a person must see before trusting a rule or a
/// decision made by it.
///
/// `severity` is the only place that says how much each one weighs.
public enum IdentityIssue: Hashable, Sendable {
  /// The code signature failed validation.
  case signatureInvalid
  /// The executable on disk no longer matches the code that is running, such as after an update
  /// replaced it.
  case changedOnDisk
  /// The executable could not be read to check its signature.
  case executableUnreadable
  /// The process exited or its pid was reused before its identity was known.
  case processGone
  /// The code has no signature, so nothing but its path names it.
  case unsigned
  /// The code is signed with no identity: only its hash names it, and nobody vouches for it.
  case adHocOnly
  /// The signing id starts with `com.apple.`, but Apple did not sign the code.
  case appleIdentifierNotPlatform
  /// The team, anchor or signing id differs from what a rule recorded: different code under a name
  /// a rule already knows.
  case identityChangedSinceRule(old: CodeIdentity, new: CodeIdentity)
  /// The code directory hash differs from what a rule recorded while the identity is the same.
  /// For code a team or Apple vouches for that is an update; for ad-hoc code, whose hash is its
  /// only name, it is a different binary. `anchor` is the current one.
  case cdhashChangedSinceRule(old: CDHash, new: CDHash, anchor: SigningAnchor)
  /// The identity is a script interpreter's, such as a shell or Python, not the script's: a rule
  /// for it covers every script it runs.
  case interpreter(name: String)
  /// A debugger is or was attached, so the running code may differ from what was signed.
  case debugged
  /// The connection came with no audit token, so the process could not be looked up reliably.
  case tokenMissing
  /// The lookup failed with an error none of the other issues names. `status` is the code the
  /// system reported, such as an `OSStatus` on macOS: a number, safe to log, and the only detail
  /// kept.
  case lookupFailed(status: Int32)

  /// How much an issue weighs.
  public enum Severity: Hashable, Sendable {
    /// The identity must not be trusted to name the code: no rule should be made from it without
    /// a person's explicit decision, and decisions made by it are suspect.
    case blocksTrust
    /// Worth showing, and the identity still names the code.
    case informational
  }

  public var severity: Severity {
    switch self {
    case .signatureInvalid, .changedOnDisk, .executableUnreadable, .processGone, .unsigned,
      .appleIdentifierNotPlatform, .identityChangedSinceRule, .interpreter, .debugged,
      .tokenMissing, .lookupFailed:
      .blocksTrust
    // The hash names ad-hoc code exactly; nobody vouching for it is worth saying, not disqualifying.
    case .adHocOnly:
      .informational
    case .cdhashChangedSinceRule(_, _, let anchor):
      anchor == .adHoc ? .blocksTrust : .informational
    }
  }
}

/// Everything wrong with `current`, compared with the identity a rule recorded when there is one.
///
/// Pure and deterministic: the issues come in a fixed order (unsigned, ad-hoc, `com.apple.`
/// spoof, interpreter, debugged, then the comparison with `recorded`). A process that is gone
/// gives `[.processGone]` whichever way the lookup said so, and a failed lookup gives its one
/// issue. Identifiers are compared byte for byte. When the team, anchor or signing id changed, a changed hash is not reported as well: the
/// code is different anyway.
public func issues(current: Resolution, recorded: CodeIdentity?) -> [IdentityIssue] {
  let identity: CodeIdentity
  switch current {
  case .gone: return [.processGone]
  case .failed(let issue): return [issue]
  case .resolved(let resolved, _): identity = resolved
  }

  var found: [IdentityIssue] = []
  if identity.anchor == .unsigned { found.append(.unsigned) }
  if identity.anchor == .adHoc { found.append(.adHocOnly) }
  if identity.anchor != .platform, let signingID = identity.signingID,
    hasAppleIdentifierPrefix(signingID)
  {
    found.append(.appleIdentifierNotPlatform)
  }
  if let interpreter = ScriptInterpreter.matching(identity) {
    found.append(.interpreter(name: interpreter.name))
  }
  if identity.debugged { found.append(.debugged) }

  if let recorded {
    if recorded.anchor != identity.anchor || !sameBytes(recorded.teamID, identity.teamID)
      || !sameBytes(recorded.signingID, identity.signingID)
    {
      found.append(.identityChangedSinceRule(old: recorded, new: identity))
    } else if let old = recorded.cdhash, let new = identity.cdhash, old != new {
      found.append(.cdhashChangedSinceRule(old: old, new: new, anchor: identity.anchor))
    }
  }
  return found
}

/// Whether two identifiers are the same bytes. `String`'s `==` treats canonically equivalent
/// spellings as equal, which would hide a changed identifier.
func sameBytes(_ lhs: String?, _ rhs: String?) -> Bool {
  switch (lhs, rhs) {
  case (nil, nil): true
  case (let lhs?, let rhs?): lhs.utf8.elementsEqual(rhs.utf8)
  default: false
  }
}

/// `com.apple.` in any ASCII case, compared on bytes: a person reads `COM.APPLE.x` as Apple's too.
private func hasAppleIdentifierPrefix(_ signingID: String) -> Bool {
  let prefix = "com.apple.".utf8
  let bytes = signingID.utf8
  return bytes.count >= prefix.count
    && zip(bytes, prefix).allSatisfy { byte, expected in
      ((UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) ? byte | 0x20 : byte) == expected
    }
}
