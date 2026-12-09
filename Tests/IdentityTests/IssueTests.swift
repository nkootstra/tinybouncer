import Identity
import Testing

let app = code(.developerID, "com.example.app", team: "ABCDE12345")
let zsh = code(.platform, "com.apple.zsh")

func resolved(_ identity: CodeIdentity) -> Resolution {
  .resolved(identity, .validatedOnDisk)
}

func with(_ identity: CodeIdentity, _ change: (inout CodeIdentity) -> Void) -> CodeIdentity {
  var changed = identity
  change(&changed)
  return changed
}

struct IssueCase: Sendable, CustomTestStringConvertible {
  let name: String
  let current: Resolution
  let recorded: CodeIdentity?
  let expected: [IdentityIssue]

  init(
    _ name: String, _ current: Resolution, recorded: CodeIdentity? = nil,
    _ expected: [IdentityIssue]
  ) {
    self.name = name
    self.current = current
    self.recorded = recorded
    self.expected = expected
  }

  var testDescription: String { name }
}

@Test(arguments: [
  // Nothing wrong.
  IssueCase("team-signed code", resolved(app), []),
  IssueCase("team-signed code checked by the kernel only", .resolved(app, .kernelOnly), []),
  IssueCase("team-signed code as recorded", resolved(app), recorded: app, []),
  IssueCase("operating-system code", resolved(code(.platform, "com.apple.Safari")), []),
  IssueCase(
    "Apple code outside the system calling itself com.apple",
    resolved(code(.platform, "com.apple.dt.Xcode", team: "ABCDE12345")), []),
  IssueCase(
    "a team's own com.apple-free id that only contains apple",
    resolved(code(.developerID, "com.example.com.apple.x", team: "ABCDE12345")), []),
  // Lookups that gave no identity.
  IssueCase("process gone", .gone, [.processGone]),
  IssueCase("process gone, as a failure", .failed(.processGone), [.processGone]),
  IssueCase("process gone, whatever a rule recorded", .gone, recorded: app, [.processGone]),
  IssueCase("invalid signature", .failed(.signatureInvalid), [.signatureInvalid]),
  IssueCase("changed on disk", .failed(.changedOnDisk), [.changedOnDisk]),
  IssueCase("unreadable executable", .failed(.executableUnreadable), [.executableUnreadable]),
  IssueCase("no audit token", .failed(.tokenMissing), [.tokenMissing]),
  IssueCase(
    "unnamed lookup error", .failed(.lookupFailed(status: -67048)), [.lookupFailed(status: -67048)]),
  IssueCase("unsigned, as a failure", .failed(.unsigned), [.unsigned]),
  // What the identity itself says.
  IssueCase("unsigned", resolved(code(.unsigned, cdhash: nil)), [.unsigned]),
  IssueCase("ad-hoc", resolved(code(.adHoc, "tool")), [.adHocOnly]),
  IssueCase(
    "com.apple id on a Developer ID signature",
    resolved(code(.developerID, "com.apple.Safari", team: "ABCDE12345")),
    [.appleIdentifierNotPlatform]),
  IssueCase(
    "com.apple id in other letter case",
    resolved(code(.appStore, "COM.Apple.x", team: "ABCDE12345")),
    [.appleIdentifierNotPlatform]),
  IssueCase(
    "com.apple id on ad-hoc code", resolved(code(.adHoc, "com.apple.Safari")),
    [.adHocOnly, .appleIdentifierNotPlatform]),
  IssueCase(
    "ad-hoc code calling itself zsh is not the interpreter",
    resolved(code(.adHoc, "com.apple.zsh")),
    [.adHocOnly, .appleIdentifierNotPlatform]),
  IssueCase("operating-system interpreter", resolved(zsh), [.interpreter(name: "zsh")]),
  IssueCase(
    "operating-system interpreter, debugged", resolved(with(zsh) { $0.debugged = true }),
    [.interpreter(name: "zsh"), .debugged]),
  IssueCase("debugged", resolved(with(app) { $0.debugged = true }), [.debugged]),
  // Compared with what a rule recorded.
  IssueCase(
    "team-signed update changes only the hash", resolved(app),
    recorded: with(app) { $0.cdhash = hashB },
    [.cdhashChangedSinceRule(old: hashB, new: hashA, anchor: .developerID)]),
  IssueCase(
    "operating-system update changes only the hash", resolved(zsh),
    recorded: with(zsh) { $0.cdhash = hashB },
    [.interpreter(name: "zsh"), .cdhashChangedSinceRule(old: hashB, new: hashA, anchor: .platform)]),
  IssueCase(
    "ad-hoc code with another hash", resolved(code(.adHoc, "tool")),
    recorded: code(.adHoc, "tool", cdhash: hashB),
    [.adHocOnly, .cdhashChangedSinceRule(old: hashB, new: hashA, anchor: .adHoc)]),
  IssueCase(
    "team changed", resolved(app), recorded: with(app) { $0.teamID = "ZYXWV98765" },
    [.identityChangedSinceRule(old: with(app) { $0.teamID = "ZYXWV98765" }, new: app)]),
  IssueCase(
    "signing id changed", resolved(app), recorded: with(app) { $0.signingID = "com.example.old" },
    [.identityChangedSinceRule(old: with(app) { $0.signingID = "com.example.old" }, new: app)]),
  IssueCase(
    "anchor changed, hash too: only the identity change is reported", resolved(app),
    recorded: with(app) {
      $0.anchor = .appStore
      $0.cdhash = hashB
    },
    [
      .identityChangedSinceRule(
        old: with(app) {
          $0.anchor = .appStore
          $0.cdhash = hashB
        }, new: app)
    ]),
  IssueCase(
    "signed code now unsigned", resolved(code(.unsigned, cdhash: nil)), recorded: app,
    [.unsigned, .identityChangedSinceRule(old: app, new: code(.unsigned, cdhash: nil))]),
  IssueCase(
    "canonically equivalent signing id is still a change",
    resolved(code(.developerID, "caf\u{E9}", team: "ABCDE12345")),
    recorded: code(.developerID, "cafe\u{301}", team: "ABCDE12345"),
    [
      .identityChangedSinceRule(
        old: code(.developerID, "cafe\u{301}", team: "ABCDE12345"),
        new: code(.developerID, "caf\u{E9}", team: "ABCDE12345"))
    ]),
])
func issuesAreFound(_ issueCase: IssueCase) {
  #expect(issues(current: issueCase.current, recorded: issueCase.recorded) == issueCase.expected)
}

@Test func severityOfEachIssue() {
  let blocking: [IdentityIssue] = [
    .signatureInvalid, .changedOnDisk, .executableUnreadable, .processGone, .unsigned,
    .appleIdentifierNotPlatform, .identityChangedSinceRule(old: app, new: zsh),
    .cdhashChangedSinceRule(old: hashA, new: hashB, anchor: .adHoc), .interpreter(name: "zsh"),
    .debugged, .tokenMissing, .lookupFailed(status: -67048),
  ]
  let informational: [IdentityIssue] =
    [.adHocOnly]
    + SigningAnchor.allCases.filter { $0 != .adHoc }.map {
      .cdhashChangedSinceRule(old: hashA, new: hashB, anchor: $0)
    }
  for issue in blocking { #expect(issue.severity == .blocksTrust, "\(issue)") }
  for issue in informational { #expect(issue.severity == .informational, "\(issue)") }
}

/// Every known interpreter is recognized by each of its signing ids under its anchor.
@Test(arguments: ScriptInterpreter.known)
func knownInterpreterIsRecognized(_ interpreter: ScriptInterpreter) {
  for signingID in interpreter.signingIDs {
    let identity = code(interpreter.anchor, signingID, team: interpreter.teamID)
    #expect(ScriptInterpreter.matching(identity)?.name == interpreter.name, "\(signingID)")
  }
}

@Test(arguments: [
  ("sh", "com.apple.sh"), ("bash", "com.apple.bash"), ("zsh", "com.apple.zsh"),
  ("dash", "com.apple.dash"), ("ksh", "com.apple.ksh"), ("csh", "com.apple.csh"),
  ("perl", "com.apple.perl"), ("perl", "com.apple.perl5"), ("ruby", "com.apple.ruby"),
  ("python3", "com.apple.python3"), ("osascript", "com.apple.osascript"),
  ("tclsh", "com.tcltk.tclsh"),
])
func operatingSystemInterpreter(name: String, signingID: String) {
  #expect(ScriptInterpreter.matching(code(.platform, signingID))?.name == name)
}

@Test(arguments: [
  ("longer id", code(.platform, "com.apple.zshx")),
  ("shorter id", code(.platform, "com.apple.zs")),
  ("other letter case", code(.platform, "com.apple.ZSH")),
  ("versioned perl spelled out", code(.platform, "com.apple.perl5_34")),
  ("the xcode-select shim", code(.platform, "com.apple.dt.xcode_select.tool-shim-public")),
  ("same id on a Developer ID signature", code(.developerID, "com.apple.zsh", team: "ABCDE12345")),
  ("same id on ad-hoc code", code(.adHoc, "com.apple.bash")),
  ("an example shell", code(.developerID, "com.example.zsh", team: "ABCDE12345")),
  (
    "executable named like a shell",
    CodeIdentity(
      anchor: .unsigned, signingID: nil, teamID: nil, cdhash: nil, executablePath: "/bin/zsh")
  ),
  ("combining mark on the last letter", code(.platform, "com.apple.zsh\u{30A}")),
])
func lookAlikeIsNotAnInterpreter(name: String, identity: CodeIdentity) {
  #expect(ScriptInterpreter.matching(identity) == nil, "\(name)")
}

@Test func teamIDIsRequiredWhenAnEntryGivesOne() {
  let runtime = ScriptInterpreter(
    name: "example", anchor: .developerID, teamID: "ABCDE12345", signingIDs: ["com.example.run"])
  #expect(runtime.matches(code(.developerID, "com.example.run", team: "ABCDE12345")))
  #expect(!runtime.matches(code(.developerID, "com.example.run", team: "ZYXWV98765")))
  #expect(!runtime.matches(code(.developerID, "com.example.run")))
}
