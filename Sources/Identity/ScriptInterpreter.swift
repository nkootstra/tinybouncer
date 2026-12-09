/// A program that runs scripts, such as a shell or Python. A connection made by a script carries
/// the interpreter's identity, not the script's, so a rule for that identity covers every script
/// it runs.
///
/// Recognized by the verified identity only (anchor, team id when given, and signing id), never by
/// a path or executable name, which anyone can copy. To add one, append to `known` with its
/// anchor and the exact signing ids its signature carries, and add a row to the tests.
public struct ScriptInterpreter: Hashable, Sendable {
  /// What to call it when warning a person, such as `zsh`.
  public var name: String
  public var anchor: SigningAnchor
  /// The team id it must carry, or nil to accept any under `anchor`. Give one for every team
  /// anchor: under those, anyone with a certificate can pick the same signing id.
  public var teamID: String?
  /// Its exact signing ids.
  public var signingIDs: Set<String>

  public init(name: String, anchor: SigningAnchor, teamID: String? = nil, signingIDs: Set<String>) {
    self.name = name
    self.anchor = anchor
    self.teamID = teamID
    self.signingIDs = signingIDs
  }

  /// The interpreters that come with macOS, as their signatures read on macOS 27.
  ///
  /// All are under Apple's anchor. Some signing ids are not what the program's name suggests:
  /// `tcsh` is signed as `com.apple.csh`, the versioned `perl5.34` as `com.apple.perl5`, and the
  /// Tcl shell as `com.tcltk.tclsh`. `/usr/bin/python3` is an `xcode-select` shim that hands over
  /// to the Command Line Tools' or Xcode's Python, signed by Apple as `com.apple.python3` but not
  /// a platform binary; the shim itself is not listed, as it starts other developer tools too.
  public static let known: [ScriptInterpreter] = [
    ScriptInterpreter(name: "sh", anchor: .platform, signingIDs: ["com.apple.sh"]),
    ScriptInterpreter(name: "bash", anchor: .platform, signingIDs: ["com.apple.bash"]),
    ScriptInterpreter(name: "zsh", anchor: .platform, signingIDs: ["com.apple.zsh"]),
    ScriptInterpreter(name: "dash", anchor: .platform, signingIDs: ["com.apple.dash"]),
    ScriptInterpreter(name: "ksh", anchor: .platform, signingIDs: ["com.apple.ksh"]),
    ScriptInterpreter(name: "csh", anchor: .platform, signingIDs: ["com.apple.csh"]),
    ScriptInterpreter(
      name: "perl", anchor: .platform, signingIDs: ["com.apple.perl", "com.apple.perl5"]),
    ScriptInterpreter(name: "ruby", anchor: .platform, signingIDs: ["com.apple.ruby"]),
    ScriptInterpreter(name: "python3", anchor: .platform, signingIDs: ["com.apple.python3"]),
    ScriptInterpreter(name: "osascript", anchor: .platform, signingIDs: ["com.apple.osascript"]),
    ScriptInterpreter(name: "tclsh", anchor: .platform, signingIDs: ["com.tcltk.tclsh"]),
  ]

  /// Whether `identity` is this interpreter's. Identifiers are compared byte for byte, not by
  /// `String` equality, which treats canonically equivalent spellings as equal.
  public func matches(_ identity: CodeIdentity) -> Bool {
    guard identity.anchor == anchor, let signingID = identity.signingID else { return false }
    if let teamID, !sameBytes(identity.teamID, teamID) { return false }
    return signingIDs.contains { sameBytes($0, signingID) }
  }

  /// The first of `known` that `identity` is, if any.
  public static func matching(_ identity: CodeIdentity) -> ScriptInterpreter? {
    known.first { $0.matches(identity) }
  }
}
