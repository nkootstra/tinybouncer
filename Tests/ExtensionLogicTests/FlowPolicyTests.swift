import ExtensionLogic
import Foundation
import Identity
import Testing
import TinyBouncerCore

private let now = Date(timeIntervalSince1970: 1_790_000_000)
private let ruleID = UUID(uuidString: "00000000-0000-4000-8000-000000000007")!

private func entry(_ action: RuleAction) -> PolicySnapshot.Entry {
  PolicySnapshot.Entry(
    ruleID: ruleID,
    definition: RuleDefinition(
      process: .any, owner: .anyone, remote: .any, ports: .any, protocol: .any,
      direction: .both, action: action, priority: .normal))
}

private func byRule(_ action: RuleAction, _ verdict: Evaluation.Verdict) -> Evaluation {
  Evaluation(verdict: verdict, reason: .rule(.onlyMatch(entry(action))), generation: 1)
}

private func byMode(_ mode: OperationMode, _ verdict: Evaluation.Verdict) -> Evaluation {
  Evaluation(verdict: verdict, reason: .noRule(mode), generation: 1)
}

struct VerdictRow: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let evaluation: Evaluation
  let reason: PolicyReason
  let ruleID: UUID?
  /// Whether the flow is dropped while enforcing; never while shadowing.
  let dropsWhenEnforcing: Bool

  init(
    _ name: String, _ evaluation: Evaluation, _ reason: PolicyReason, rule: Bool = false,
    drops: Bool = false
  ) {
    testDescription = name
    self.evaluation = evaluation
    self.reason = reason
    ruleID = rule ? ExtensionLogicTests.ruleID : nil
    dropsWhenEnforcing = drops
  }
}

private let verdictTable: [VerdictRow] = [
  VerdictRow("a deny rule drops", byRule(.deny, .deny), .denyRule, rule: true, drops: true),
  VerdictRow("an allow rule allows", byRule(.allow, .allow), .allowRule, rule: true),
  VerdictRow("an ask rule in alert allows and logs ask", byRule(.ask, .ask), .ask, rule: true),
  VerdictRow("an ask rule in silent allow allows", byRule(.ask, .allow), .modeAllow, rule: true),
  VerdictRow(
    "an ask rule in silent deny would deny by the mode", byRule(.ask, .deny), .modeDeny,
    rule: true),
  VerdictRow("no rule in alert allows and logs ask", byMode(.alert, .ask), .ask),
  VerdictRow("no rule in silent allow allows", byMode(.silentAllow, .allow), .modeAllow),
  VerdictRow(
    "no rule in silent deny would deny by the mode", byMode(.silentDeny, .deny), .modeDeny),
  VerdictRow(
    "a paused filter allows",
    Evaluation(verdict: .allow, reason: .filterPaused(until: now + 60), generation: 1),
    .filterPaused),
  VerdictRow(
    "a filter that is off allows", Evaluation(verdict: .allow, reason: .filterOff, generation: 1),
    .filterOff),
]

/// Only a deny rule drops a flow, and only while enforcing: `ask` and a deny from the mode are
/// allowed and logged.
@Test(arguments: verdictTable, EnforcementStage.allCases)
func onlyADenyRuleDropsAndOnlyWhileEnforcing(row: VerdictRow, stage: EnforcementStage) {
  let outcome = PolicyOutcome(row.evaluation, stage: stage)
  #expect(outcome.verdict == row.evaluation.verdict)
  #expect(outcome.reason == row.reason)
  #expect(outcome.ruleID == row.ruleID)
  #expect(outcome.stage == stage)
  #expect(outcome.drops == (row.dropsWhenEnforcing && stage == .enforce))
}

private let browser = ProcessIdentity(
  codeID: CodeID("ABCDE12345/com.example.browser")!, path: "/Applications/Browser")
private let outgoing = FlowFacts(
  direction: .outbound, socketProtocol: 6, remoteHostname: "tracker.example.com",
  remoteHost: "192.0.2.7", remotePort: 443, localPort: 50_000, effectiveUserID: 501)

private func policy(
  _ rules: [Rule], mode: OperationMode = .silentAllow, filter: FilterState = .running,
  storeUnavailable: Bool = false
) -> FlowPolicy {
  FlowPolicy(
    snapshot: PolicySnapshot(
      rules: rules, activeProfile: nil, mode: mode, filter: filter, generation: 3),
    storeUnavailable: storeUnavailable)
}

private func denyRule(
  process: ProcessMatch = .any, remote: RemoteMatch = .domain("tracker.example.com")
) -> Rule {
  Rule(
    id: ruleID,
    definition: RuleDefinition(
      process: process, owner: .anyone, remote: remote, ports: .any, protocol: .any,
      direction: .both, action: .deny, priority: .normal),
    lifetime: .forever, enabled: true, origin: .user, createdBy: "test", createdAt: now)
}

/// Every way the rules are not asked allows the flow, a deny rule in a policy that cannot be
/// trusted included.
@Test func flowsAreAllowedWhenTheRulesCannotBeAsked() {
  let connection = outgoing.connection(by: browser)
  #expect(
    PolicyOutcome.decide(connection, policy: nil, stage: .enforce, at: now)
      == .allowed(.noPolicy, stage: .enforce))
  #expect(
    PolicyOutcome.decide(
      connection, policy: policy([denyRule()], storeUnavailable: true), stage: .enforce, at: now)
      == .allowed(.storeUnavailable, stage: .enforce))
  #expect(
    PolicyOutcome.decide(nil, policy: policy([denyRule()]), stage: .enforce, at: now)
      == .allowed(.notDecidable, stage: .enforce))
}

/// A deny rule for the hostname drops the flow whoever opened it; one that names a process
/// passes an unidentified program by.
@Test func aDenyRuleDecidesFromTheHostnameAndTheProcess() {
  let byHost = policy([denyRule()])
  let byProcess = policy([denyRule(process: .codeID(browser.codeID!))])
  for process in [browser, .unidentified] {
    let outcome = PolicyOutcome.decide(
      outgoing.connection(by: process), policy: byHost, stage: .enforce, at: now)
    #expect(outcome.drops && outcome.reason == .denyRule && outcome.ruleID == ruleID)
  }
  #expect(
    PolicyOutcome.decide(
      outgoing.connection(by: browser), policy: byProcess, stage: .enforce, at: now
    ).drops)
  #expect(
    PolicyOutcome.decide(
      outgoing.connection(by: .unidentified), policy: byProcess, stage: .enforce, at: now
    ).reason == .modeAllow)
}

struct FactsRow: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let facts: FlowFacts
  let expected: ConnectionAttempt?
}

private func attempt(
  hostname: String? = "tracker.example.com", address: String? = "192.0.2.7", port: UInt16? = 443,
  protocol: NetworkProtocol = .tcp, direction: Direction = .outgoing, owner: ProcessOwner = .me
) -> ConnectionAttempt {
  ConnectionAttempt(
    process: browser, owner: owner, remoteHostname: hostname,
    remoteAddress: address.flatMap { InternetAddress($0) }, port: port, protocol: `protocol`,
    direction: direction)
}

private func facts(_ change: (inout FlowFacts) -> Void) -> FlowFacts {
  var facts = outgoing
  change(&facts)
  return facts
}

private let factsTable: [FactsRow] = [
  FactsRow(testDescription: "outgoing TCP", facts: outgoing, expected: attempt()),
  FactsRow(
    testDescription: "incoming takes the local port",
    facts: facts { $0.direction = .inbound },
    expected: attempt(port: 50_000, direction: .incoming)),
  FactsRow(
    testDescription: "no direction cannot be decided", facts: facts { $0.direction = .unknown },
    expected: nil),
  FactsRow(
    testDescription: "another protocol cannot be decided",
    facts: facts { $0.socketProtocol = 132 }, expected: nil),
  FactsRow(
    testDescription: "UDP", facts: facts { $0.socketProtocol = 17 },
    expected: attempt(protocol: .udp)),
  FactsRow(
    testDescription: "ICMPv6 has no port", facts: facts { $0.socketProtocol = 58 },
    expected: attempt(port: nil, protocol: .icmp)),
  FactsRow(
    testDescription: "an empty hostname is none", facts: facts { $0.remoteHostname = "" },
    expected: attempt(hostname: nil)),
  FactsRow(
    testDescription: "a zone is left out of the address",
    facts: facts { $0.remoteHost = "fe80::1%en0" }, expected: attempt(address: "fe80::1")),
  FactsRow(
    testDescription: "a name is not an address", facts: facts { $0.remoteHost = "example.com" },
    expected: attempt(address: nil)),
  FactsRow(
    testDescription: "root is the system", facts: facts { $0.effectiveUserID = 0 },
    expected: attempt(owner: .system)),
  FactsRow(
    testDescription: "a system account is the system", facts: facts { $0.effectiveUserID = 499 },
    expected: attempt(owner: .system)),
  FactsRow(
    testDescription: "nobody is the system", facts: facts { $0.effectiveUserID = 4_294_967_294 },
    expected: attempt(owner: .system)),
  FactsRow(
    testDescription: "no user id is another user", facts: facts { $0.effectiveUserID = nil },
    expected: attempt(owner: .otherUser)),
]

@Test(arguments: factsTable)
func theRulesAreAskedAboutWhatTheSystemTold(row: FactsRow) {
  #expect(row.facts.connection(by: browser) == row.expected)
}

private let found = CodeIdentity(
  anchor: .developerID, signingID: "com.example.browser", teamID: "ABCDE12345", cdhash: nil,
  executablePath: "/Applications/Browser")

/// What each answer of a lookup gives the rules: the code, a path for unsigned code only, no
/// program for a lasting issue, and no answer at all for one that may pass.
@Test(arguments: [
  (Resolution.resolved(found, .kernelOnly), browser as ProcessIdentity?),
  (.failed(.unsigned), ProcessIdentity(codeID: nil, path: "/tmp/tool")),
  (.failed(.signatureInvalid), .unidentified),
  (.failed(.changedOnDisk), .unidentified),
  (.failed(.adHocOnly), .unidentified),
  (.gone, nil),
  (.failed(.processGone), nil),
  (.failed(.executableUnreadable), nil),
  (.failed(.tokenMissing), nil),
  (.failed(.lookupFailed(status: 100_001)), nil),
])
func aLookupGivesTheRulesWhatItCanVouchFor(resolution: Resolution, expected: ProcessIdentity?) {
  #expect(ProcessIdentity(resolution, executablePath: "/tmp/tool") == expected)
  #expect(ProcessIdentity.needsExecutablePath(resolution) == (resolution == .failed(.unsigned)))
}

/// What the rules decide for a flow whose program could not be identified (the lookup failed or
/// came too late), by the rules in force and the stage: the rules that name no process apply to
/// it, the ones that name a process do not match it, and nothing but a deny drops it.
struct UnidentifiedRow: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let rules: [Rule]
  let mode: OperationMode
  let stage: EnforcementStage
  let reason: PolicyReason
  let verdict: Evaluation.Verdict
  let drops: Bool
}

private let byBrowser = ProcessMatch.codeID(browser.codeID!)

private let unidentifiedTable: [UnidentifiedRow] = [
  UnidentifiedRow(
    testDescription: "a deny for every program drops while enforcing",
    rules: [denyRule()], mode: .alert, stage: .enforce, reason: .denyRule, verdict: .deny,
    drops: true),
  UnidentifiedRow(
    testDescription: "a deny for every program is only logged while shadowing",
    rules: [denyRule()], mode: .alert, stage: .shadow, reason: .denyRule, verdict: .deny,
    drops: false),
  UnidentifiedRow(
    testDescription: "a deny naming a process does not match",
    rules: [denyRule(process: byBrowser)], mode: .alert, stage: .enforce, reason: .ask,
    verdict: .ask, drops: false),
  UnidentifiedRow(
    testDescription: "a deny naming a process leaves the deny for every program to decide",
    rules: [denyRule(process: byBrowser), denyRule()], mode: .alert, stage: .enforce,
    reason: .denyRule, verdict: .deny, drops: true),
  UnidentifiedRow(
    testDescription: "no rule in alert is allowed and logged as ask",
    rules: [], mode: .alert, stage: .enforce, reason: .ask, verdict: .ask, drops: false),
  UnidentifiedRow(
    testDescription: "no rule in silent allow is allowed",
    rules: [], mode: .silentAllow, stage: .enforce, reason: .modeAllow, verdict: .allow,
    drops: false),
  UnidentifiedRow(
    testDescription: "no rule in silent deny is not dropped",
    rules: [], mode: .silentDeny, stage: .enforce, reason: .modeDeny, verdict: .deny,
    drops: false),
]

@Test(arguments: unidentifiedTable)
func anUnidentifiedProgramIsDecidedByTheRules(row: UnidentifiedRow) {
  let held = policy(row.rules, mode: row.mode)
  // A lookup that failed or came too late leaves no process; one that found an issue names none.
  for process in [nil, ProcessIdentity.unidentified] {
    let outcome = PolicyOutcome.decide(
      outgoing, by: process, policy: held, stage: row.stage, at: now)
    #expect(outcome.reason == row.reason)
    #expect(outcome.verdict == row.verdict)
    #expect(outcome.drops == row.drops)
  }
}

/// Real errors still allow without asking the rules, whatever they say.
@Test func withoutAnAnswerOrWithAnErrorTheFlowIsStillAllowed() {
  let byHost = policy([denyRule()])
  let byProcess = policy([denyRule(), denyRule(process: byBrowser)])
  #expect(
    PolicyOutcome.decide(outgoing, by: nil, policy: nil, stage: .enforce, at: now)
      == .allowed(.noPolicy, stage: .enforce))
  #expect(
    PolicyOutcome.decide(
      outgoing, by: nil, policy: policy([denyRule()], storeUnavailable: true), stage: .enforce,
      at: now) == .allowed(.storeUnavailable, stage: .enforce))
  #expect(
    PolicyOutcome.decide(
      outgoing, by: nil, policy: policy([denyRule()], filter: .off), stage: .enforce, at: now
    ).reason == .filterOff)
  #expect(
    PolicyOutcome.decide(
      outgoing, by: nil, policy: policy([denyRule()], filter: .paused(until: now + 60)),
      stage: .enforce, at: now
    ).reason == .filterPaused)
  // A flow never looked up, for want of room, is allowed unasked when a rule names a process.
  #expect(
    PolicyOutcome.decideUnlooked(outgoing, policy: byProcess, stage: .enforce, at: now)
      == .allowed(.noIdentityInTime, stage: .enforce))
  #expect(
    PolicyOutcome.decideUnlooked(outgoing, policy: byHost, stage: .enforce, at: now).drops)
}

/// A flow is worth holding for its program only when a rule names one and the rules are asked.
@Test func onlyARuleInForceThatNamesAProgramNeedsIt() {
  let byProcess = [denyRule(process: .codeID(browser.codeID!))]
  #expect(policy(byProcess, filter: .running).needsProgram(at: now))
  #expect(!policy([denyRule()], filter: .running).needsProgram(at: now))
  #expect(!policy(byProcess, filter: .off).needsProgram(at: now))
  #expect(!policy(byProcess, filter: .paused(until: now + 60)).needsProgram(at: now))
  #expect(policy(byProcess, filter: .paused(until: now)).needsProgram(at: now))
  #expect(!policy(byProcess, filter: .running, storeUnavailable: true).needsProgram(at: now))
}

/// An Info.plist value by the name a test row gives it.
private func infoValue(_ name: String) -> Any? {
  switch name {
  case "true": true
  case "false": false
  case "one": 1
  case "missing": nil
  default: name
  }
}

@Test(arguments: [
  ("true", EnforcementStage.enforce), ("YES", .enforce), ("false", .shadow), ("NO", .shadow),
  ("", .shadow), ("yes please", .shadow), ("one", .shadow), ("missing", .shadow),
])
func onlyAnExplicitYesEnforces(value: String, stage: EnforcementStage) {
  #expect(EnforcementStage(infoValue: infoValue(value)) == stage)
}

@Test func theHolderStartsEmptyAndKeepsTheLatest() {
  let holder = PolicySnapshotHolder()
  #expect(holder.current.policy == nil)
  #expect(holder.current.stage == .shadow)
  holder.publish(policy([]))
  holder.publish(policy([denyRule()]))
  holder.setStage(.enforce)
  #expect(holder.current.policy?.snapshot.generation == 3)
  #expect(holder.current.stage == .enforce)
  #expect(
    PolicyOutcome.decide(
      outgoing.connection(by: browser), policy: holder.current.policy, stage: .enforce, at: now
    ).drops)
}
