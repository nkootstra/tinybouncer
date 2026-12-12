import ExtensionLogic
import Foundation
import Identity
import Testing
import TinyBouncerCore

private let hash = CDHash(hex: String(repeating: "a", count: 40))!
private let otherHash = CDHash(hex: String(repeating: "b", count: 40))!

private func code(
  _ anchor: SigningAnchor, signingID: String? = "com.example.tool", teamID: String? = "ABCDE12345",
  cdhash: CDHash? = hash, platformBinary: Bool = false, debugged: Bool = false
) -> CodeIdentity {
  CodeIdentity(
    anchor: anchor, signingID: signingID, teamID: teamID, cdhash: cdhash,
    platformBinary: platformBinary, debugged: debugged)
}

struct RiskRow: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let resolution: Resolution
  var recorded: CodeIdentity?
  let risky: Bool

  init(_ name: String, _ resolution: Resolution, recorded: CodeIdentity? = nil, risky: Bool) {
    testDescription = name
    self.resolution = resolution
    self.recorded = recorded
    self.risky = risky
  }
}

/// How each answer of the code identity lookup reads as risk, the table `alertOnRisk` depends on.
private let riskTable: [RiskRow] = [
  RiskRow(
    "an Apple platform binary",
    .resolved(
      code(.platform, signingID: "com.apple.curl", teamID: nil, platformBinary: true),
      .kernelOnly), risky: false),
  RiskRow(
    "Apple's own tool that is not a platform binary",
    .resolved(code(.platform, signingID: "com.apple.python3", teamID: "APPLE12345"), .kernelOnly),
    risky: false),
  RiskRow("Developer ID code", .resolved(code(.developerID), .validatedOnDisk), risky: false),
  RiskRow("App Store code", .resolved(code(.appStore), .kernelSignature), risky: false),
  RiskRow(
    "a script interpreter by Apple",
    .resolved(code(.platform, signingID: "com.apple.bash", teamID: nil), .kernelOnly),
    risky: false),
  RiskRow(
    "a Developer ID update of a rule's program",
    .resolved(code(.developerID, cdhash: otherHash), .kernelOnly), recorded: code(.developerID),
    risky: false),
  RiskRow("a development build", .resolved(code(.development), .kernelOnly), risky: true),
  RiskRow("an enterprise build", .resolved(code(.enterprise), .kernelOnly), risky: true),
  RiskRow("a TestFlight build", .resolved(code(.testFlight), .kernelOnly), risky: true),
  RiskRow(
    "ad-hoc code",
    .resolved(code(.adHoc, signingID: "a.out", teamID: nil), .kernelOnly), risky: true),
  RiskRow(
    "unsigned code", .resolved(code(.unsigned, teamID: nil, cdhash: nil), .kernelOnly),
    risky: true),
  RiskRow("a lookup that found no signature", .failed(.unsigned), risky: true),
  RiskRow("a signature that does not hold", .failed(.signatureInvalid), risky: true),
  RiskRow("a file changed on disk", .failed(.changedOnDisk), risky: true),
  RiskRow(
    "a com.apple. name Apple did not sign",
    .resolved(code(.developerID, signingID: "com.apple.fake"), .kernelOnly), risky: true),
  RiskRow(
    "a debugged Developer ID program", .resolved(code(.developerID, debugged: true), .kernelOnly),
    risky: true),
  RiskRow(
    "a team that is not the one a rule recorded",
    .resolved(code(.developerID, teamID: "ZZZZZ99999"), .kernelOnly), recorded: code(.developerID),
    risky: true),
  RiskRow(
    "an ad-hoc binary other than the one a rule recorded",
    .resolved(code(.adHoc, teamID: nil, cdhash: otherHash), .kernelOnly),
    recorded: code(.adHoc, teamID: nil), risky: true),
  RiskRow("a process that is gone", .gone, risky: false),
  RiskRow("a process that exited", .failed(.processGone), risky: false),
  RiskRow("an unreadable executable", .failed(.executableUnreadable), risky: false),
  RiskRow("no audit token", .failed(.tokenMissing), risky: false),
  RiskRow("a failed lookup", .failed(.lookupFailed(status: 100_001)), risky: false),
]

@Test(arguments: riskTable)
func aLookupReadsAsRiskOrNot(row: RiskRow) {
  #expect(ProgramRisk.isRisky(row.resolution, recorded: row.recorded) == row.risky)
}

private let outgoing = FlowFacts(
  direction: .outbound, socketProtocol: 6, remoteHostname: "tracker.example.com",
  remoteHost: "192.0.2.7", remotePort: 443, localPort: 50_000, effectiveUserID: 501)
private let program = ProcessIdentity(
  codeID: CodeID("ABCDE12345/com.example.tool")!, path: "/Applications/Tool")
private let now = Date(timeIntervalSince1970: 1_790_000_000)

private func quiet(storeUnavailable: Bool = false, filter: FilterState = .running) -> FlowPolicy {
  FlowPolicy(
    snapshot: PolicySnapshot(
      rules: [], activeProfile: nil, mode: .alertOnRisk, filter: filter, generation: 1),
    storeUnavailable: storeUnavailable)
}

/// In `alertOnRisk` the flow's risk, set by the extension, is what separates a flow that is
/// asked about from one that is allowed and logged like `silentAllow`.
@Test func theRiskOfTheProgramDecidesWhetherTheFlowIsAsked() {
  let risky = PolicyOutcome.decide(
    outgoing, by: program, risky: true, policy: quiet(), stage: .enforce, at: now)
  #expect(risky.verdict == .ask && risky.reason == .ask && !risky.drops)
  let trusted = PolicyOutcome.decide(
    outgoing, by: program, risky: false, policy: quiet(), stage: .enforce, at: now)
  #expect(trusted.verdict == .allow && trusted.reason == .modeAllow)
  #expect(
    AskDecision.decide(trusted, appConnected: true, canResume: true, identified: true)
      == .notAsked)
  #expect(
    AskDecision.decide(risky, appConnected: true, canResume: true, identified: true) == .hold)
  // A risky program no alert can name, such as a signature that does not hold, is not held.
  let unnamed = PolicyOutcome.decide(
    outgoing, by: .unidentified, risky: true, policy: quiet(), stage: .enforce, at: now)
  #expect(
    AskDecision.decide(unnamed, appConnected: true, canResume: true, identified: false)
      == .unasked(.askNotHeld))
  // No lookup at all is not risky, so it is allowed like silentAllow.
  let none = PolicyOutcome.decide(
    outgoing, by: nil, policy: quiet(), stage: .enforce, at: now)
  #expect(none.verdict == .allow && none.reason == .modeAllow)
}

/// Quiet mode needs to know the program for any flow the rules decide, so the filter waits for
/// the lookup, unless nothing is decided at all.
@Test func quietModeNeedsTheProgramEvenWhenNoRuleNamesOne() {
  #expect(quiet().needsProgram(at: now))
  #expect(!quiet(storeUnavailable: true).needsProgram(at: now))
  #expect(!quiet(filter: .off).needsProgram(at: now))
  let alert = FlowPolicy(
    snapshot: PolicySnapshot(
      rules: [], activeProfile: nil, mode: .alert, filter: .running, generation: 1),
    storeUnavailable: false)
  #expect(!alert.needsProgram(at: now))
}
