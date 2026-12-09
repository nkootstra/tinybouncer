/// Who vouches for a process's code signature: the certificate chain the signature satisfies, as
/// `CodeResolver` in IdentityResolver establishes it with code-signing requirements.
///
/// The anchor decides how far the signing id and team id can be believed. Under `platform` and
/// the team anchors a certificate authority vouches for them; under `adHoc` whoever built the code
/// chose them, and under `unsigned` there are none.
public enum SigningAnchor: String, Hashable, Sendable, CaseIterable {
  /// Signed by Apple itself (`anchor apple`): the operating system's own code and Apple's tools
  /// outside it. The Command Line Tools' Python, for example, satisfies `anchor apple` and carries
  /// Apple's team id without being a platform binary; `CodeIdentity.platformBinary` tells the two
  /// apart.
  case platform
  /// Distributed through the Mac App Store.
  case appStore
  /// Signed with a Developer ID certificate for distribution outside the App Store.
  case developerID
  /// Signed with a development certificate, as Xcode does for a developer's own builds.
  case development
  /// Signed with an enterprise distribution certificate. The resolver does not tell it apart yet.
  case enterprise
  /// Distributed through TestFlight. The resolver does not tell it apart yet.
  case testFlight
  /// Signed with no identity, including code the linker signed. Only the code directory hash means
  /// anything; the signing id is whatever the builder chose. The resolver also gives this for code
  /// signed by a certificate no Apple root vouches for, or of an Apple kind it does not recognize:
  /// the hash still names that code exactly.
  case adHoc
  /// No code signature at all.
  case unsigned

  /// Whether a certificate issued to a developer team vouches for the code, so that its team id
  /// and signing id together name it.
  public var isTeamSigned: Bool {
    switch self {
    case .appStore, .developerID, .development, .enterprise, .testFlight: true
    case .platform, .adHoc, .unsigned: false
    }
  }
}

/// What macOS reports about the code a process runs: its signature's anchor, identifiers, code
/// directory hash and the flags that bear on trusting it.
///
/// Built by `CodeResolver` in IdentityResolver from the kernel's view of the running process;
/// tests build it directly. Making one checks nothing: `codeID` and
/// `issues(current:recorded:)` judge it.
public struct CodeIdentity: Hashable, Sendable {
  public var anchor: SigningAnchor
  /// The signing identifier, such as `com.example.app`. Vouched for only under `platform` and the
  /// team anchors; under `adHoc` the builder chose it.
  public var signingID: String?
  /// The developer team's identifier, such as `ABCDE12345`, under a team anchor. Apple's own tools
  /// outside the operating system carry Apple's.
  public var teamID: String?
  /// The code directory hash the kernel enforces for every page it loads. Nil only for unsigned
  /// code.
  public var cdhash: CDHash?
  /// Whether the code opted into the hardened runtime, which refuses injected libraries and
  /// debuggers unless it grants an exception.
  public var hardenedRuntime: Bool
  /// Whether the kernel treats the code as part of the operating system.
  public var platformBinary: Bool
  /// Whether a debugger is attached or was, so the running code may differ from what was signed.
  public var debugged: Bool
  /// The executable's path. Shown to people, never used to decide: a path can be renamed, replaced
  /// or reused after the check.
  public var executablePath: String?

  public init(
    anchor: SigningAnchor, signingID: String?, teamID: String?, cdhash: CDHash?,
    hardenedRuntime: Bool = false, platformBinary: Bool = false, debugged: Bool = false,
    executablePath: String? = nil
  ) {
    self.anchor = anchor
    self.signingID = signingID
    self.teamID = teamID
    self.cdhash = cdhash
    self.hardenedRuntime = hardenedRuntime
    self.platformBinary = platformBinary
    self.debugged = debugged
    self.executablePath = executablePath
  }

  /// The identifier a rule matches this code by, or nil when nothing stable names it.
  ///
  /// - `platform`: `apple/<signing id>`. Only Apple's anchor gives this form, so code that merely
  ///   calls itself `com.apple.…` never gets it. A team id is left out: the anchor already says
  ///   Apple signed the code.
  /// - A team anchor: `TEAMID/<signing id>`; nil without a team id.
  /// - `adHoc`: `cdhash/<hash>`, as its signing id proves nothing. A rebuild is a new identity.
  /// - `unsigned`: nil; only a path can name it.
  ///
  /// Also nil when the team id or signing id is not one `CodeID` accepts.
  public var codeID: CodeID? {
    switch anchor {
    case .platform:
      signingID.flatMap(CodeID.init(platformSigningID:))
    case .appStore, .developerID, .development, .enterprise, .testFlight:
      teamID.flatMap { team in signingID.flatMap { CodeID(teamID: team, signingID: $0) } }
    case .adHoc:
      cdhash.map(CodeID.init(adHoc:))
    case .unsigned:
      nil
    }
  }
}

/// A code directory hash: the 20 bytes the kernel records for a signed executable, written as 40
/// lowercase hexadecimal digits.
public struct CDHash: Hashable, Sendable, CustomStringConvertible {
  public static let byteCount = 20

  public let bytes: [UInt8]

  /// Fails unless `bytes` holds exactly 20 bytes.
  public init?(bytes: some Sequence<UInt8>) {
    let bytes = Array(bytes)
    guard bytes.count == Self.byteCount else { return nil }
    self.bytes = bytes
  }

  /// Fails unless `hex` is exactly 40 lowercase hexadecimal digits, so each hash has one spelling.
  public init?(hex: some StringProtocol) {
    let digits = Array(hex.utf8)
    guard digits.count == Self.byteCount * 2 else { return nil }
    var bytes: [UInt8] = []
    bytes.reserveCapacity(Self.byteCount)
    for index in stride(from: 0, to: digits.count, by: 2) {
      guard let high = Self.value(of: digits[index]), let low = Self.value(of: digits[index + 1])
      else { return nil }
      bytes.append(high << 4 | low)
    }
    self.bytes = bytes
  }

  /// The 40 lowercase hexadecimal digits.
  public var hex: String {
    let digits = Array("0123456789abcdef".utf8)
    var text: [UInt8] = []
    text.reserveCapacity(Self.byteCount * 2)
    for byte in bytes {
      text.append(digits[Int(byte >> 4)])
      text.append(digits[Int(byte & 0x0f)])
    }
    return String(decoding: text, as: UTF8.self)
  }

  public var description: String { hex }

  private static func value(of digit: UInt8) -> UInt8? {
    switch digit {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
    default: nil
    }
  }
}

/// The plain values a kernel audit token carries about a process, as a value tests can build.
///
/// The pair (`pid`, `pidVersion`) names one process image: the kernel bumps `pidVersion` on every
/// `exec` and when it gives a pid to a new process, so a pid alone may name a different program
/// than the one first looked up, and the pair never does.
public struct AuditTokenFields: Hashable, Sendable {
  public var pid: Int32
  public var pidVersion: Int32
  public var effectiveUserID: UInt32
  public var realUserID: UInt32
  public var effectiveGroupID: UInt32
  public var realGroupID: UInt32
  /// The user who logged in to start the session, kept across `su` and `sudo`.
  public var auditUserID: UInt32
  public var auditSessionID: Int32

  public init(
    pid: Int32, pidVersion: Int32, effectiveUserID: UInt32, realUserID: UInt32,
    effectiveGroupID: UInt32, realGroupID: UInt32, auditUserID: UInt32, auditSessionID: Int32
  ) {
    self.pid = pid
    self.pidVersion = pidVersion
    self.effectiveUserID = effectiveUserID
    self.realUserID = realUserID
    self.effectiveGroupID = effectiveGroupID
    self.realGroupID = realGroupID
    self.auditUserID = auditUserID
    self.auditSessionID = auditSessionID
  }
}
