import Identity

/// Whether the program behind a flow is one nobody vouches for, which is what `alertOnRisk` asks
/// about. It reads only what the code identity lookup gave; it never reads a clock or the system.
///
/// Risky:
/// - code with no signature (`unsigned`), or signed with no identity (`adHoc`);
/// - signed, but not by Apple, Developer ID or the Mac App Store (`development`, `enterprise` and
///   `testFlight` anchors, which the resolver may give);
/// - a signature that does not hold (`signatureInvalid`), a file changed on disk since the code
///   started (`changedOnDisk`), a `com.apple.` signing id Apple did not sign
///   (`appleIdentifierNotPlatform`), a debugger attached (`debugged`);
/// - an identity, or an ad-hoc code directory hash, that differs from what a rule recorded
///   (`identityChangedSinceRule`, `cdhashChangedSinceRule` when the issue blocks trust), when the
///   caller knows what a rule recorded (`recorded`).
///
/// Not risky:
/// - Apple's platform binaries and Apple-signed tools (`platform`), Developer ID and App Store
///   code with a signature that holds, even when a new code directory hash is only an update;
/// - script interpreters (`interpreter`), since they are Apple's own or the person's, and a shell
///   would otherwise ask about every script;
/// - a lookup that gave no identity for a reason that may pass (`processGone`,
///   `executableUnreadable`, `tokenMissing`, `lookupFailed`), and no lookup at all: such a flow
///   has no program an alert could name, so it is allowed and logged as before.
public enum ProgramRisk {
  /// Whether `resolution` names a risky program. `recorded` is the identity a rule recorded for
  /// the same code, when there is one.
  public static func isRisky(_ resolution: Resolution, recorded: CodeIdentity? = nil) -> Bool {
    if case .resolved(let identity, _) = resolution {
      switch identity.anchor {
      case .platform, .appStore, .developerID: break
      case .development, .enterprise, .testFlight, .adHoc, .unsigned: return true
      }
    }
    return issues(current: resolution, recorded: recorded).contains(where: weighs)
  }

  /// Whether `issue` makes a program risky.
  static func weighs(_ issue: IdentityIssue) -> Bool {
    switch issue {
    case .signatureInvalid, .changedOnDisk, .unsigned, .adHocOnly, .appleIdentifierNotPlatform,
      .identityChangedSinceRule, .debugged:
      true
    case .cdhashChangedSinceRule:
      issue.severity == .blocksTrust
    case .interpreter, .executableUnreadable, .processGone, .tokenMissing, .lookupFailed:
      false
    }
  }
}
