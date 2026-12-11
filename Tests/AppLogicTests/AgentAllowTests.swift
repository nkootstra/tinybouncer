import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

private let now = Date(timeIntervalSince1970: 1_790_000_000)

private func definition(host: String = "upload.example.com") -> RuleDefinition {
  RuleDefinition(
    process: .codeID(CodeID("ABCDE12345/com.example.sync")!), owner: .me,
    remote: .host(DNSName(host)), ports: .only([PortRange(443)]), protocol: .tcp,
    direction: .outgoing, action: .allow, priority: .normal)
}

/// The service with narrow allows on, a client for the agent that makes them and a session for
/// the app that reads them, all over the same service.
private struct World {
  let agent: ControlClient
  let session: ControlSession
  let person: ControlClient

  init(setting: AgentNarrowAllow = .on, agentName: String = "example-agent") {
    let service = PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .silentDeny, agentNarrowAllow: setting,
        extensionHealth: .healthy, productVersion: "0.0.0-test"))
    let appCaller = Caller(
      role: .admin,
      identity: CallerIdentity(kind: .app, name: "Tiny Bouncer", session: UUID()))
    agent = ControlClient(
      transport: InProcessTransport(
        service: service,
        caller: Caller(
          role: .agent,
          identity: CallerIdentity(kind: .mcp, name: agentName, session: UUID()))))
    person = ControlClient(transport: InProcessTransport(service: service, caller: appCaller))
    let transport = InProcessTransport(service: service, caller: appCaller)
    session = ControlSession { _ in ControlClient(transport: transport) }
  }

  /// Reads the way the app does: the agent's rules, the audit only when a rule is not placed yet.
  func read(_ tracker: inout AgentAllowTracker, at now: Date = Date()) async throws
    -> [AgentAllow]
  {
    let rules = try await session.agentRules().get()
    if tracker.needsAudit(for: rules, at: now) {
      let audit = try await session.recentAudit(at: now).get()
      tracker.place(rules, among: audit.entries, complete: audit.complete, at: now)
    }
    return tracker.active(in: rules, at: now)
  }
}

/// A narrow allow the service made on its own is found and listed; a rule of the agent's that a
/// person approved is the same rule from the agent, and is not. Undoing removes it, with no
/// confirmation, and it is gone from the list.
@Test func onlyWhatWasMadeWithoutAskingIsListed() async throws {
  let world = World()
  let end = Date().addingTimeInterval(1800)
  let narrow = try await world.agent.addRule(
    NewRule(definition: definition(), lifetime: .until(end)))
  #expect(narrow.status == .known(.applied))
  // Wider than narrow: a proposal, approved by a person, whose rule is the agent's all the same.
  let wide = try await world.agent.addRule(
    NewRule(definition: definition(host: "other.example.com"), lifetime: .until(end)).widened())
  let proposal = try #require(wide.proposal)
  _ = try await world.person.approveProposal(id: proposal.id)
  let agentRules = try await world.session.agentRules().get()
  #expect(agentRules.count == 2)

  var tracker = AgentAllowTracker()
  let allows = try await world.read(&tracker)
  #expect(allows.map(\.id) == [try #require(narrow.rule?.id)])
  let allow = try #require(allows.first)
  #expect(allow.requester == "example-agent")
  #expect(allow.program == "ABCDE12345/com.example.sync")
  #expect(allow.remote == "upload.example.com")
  #expect(allow.traffic == "TCP, outgoing, port 443")
  #expect(!(try await world.session.recentAudit(at: Date()).get().entries.isEmpty))

  let undone = await world.session.undo(allow)
  #expect(undone.succeeded)
  #expect(try await world.read(&tracker).isEmpty)
  #expect(await world.session.undo(allow).message == "It is gone already.")
}

extension NewRule {
  /// The same rule for any port, which is not narrow.
  fileprivate func widened() -> NewRule {
    var rule = self
    rule.definition.ports = .any
    return rule
  }
}

/// The audit log is read once for a rule at a revision, never again, and a rule changed by someone
/// else since is not offered for undo as it was made.
@Test func theAuditIsReadOnlyForARuleNotPlacedYet() async throws {
  let world = World()
  let end = Date().addingTimeInterval(1800)
  let made = try await world.agent.addRule(NewRule(definition: definition(), lifetime: .until(end)))
  let rules = try await world.session.agentRules().get()
  var tracker = AgentAllowTracker()
  #expect(tracker.needsAudit(for: rules, at: Date()))
  let audit = try await world.session.recentAudit(at: Date()).get()
  #expect(audit.complete)
  tracker.place(rules, among: audit.entries, complete: audit.complete, at: Date())
  #expect(!tracker.needsAudit(for: rules, at: Date()))
  #expect(tracker.active(in: rules, at: Date()).count == 1)

  var changed = try #require(made.rule)
  changed.revision += 1
  #expect(tracker.needsAudit(for: [changed], at: Date()))
  // A rule changed since is no longer what the agent made: nothing placed for it, so nothing listed.
  #expect(tracker.active(in: [changed], at: Date()).isEmpty)
}

/// When older entries may exist, a rule found in none of those read is looked for again, not
/// taken for a person's.
@Test func anIncompleteAuditPlacesNothingForGood() async throws {
  let world = World()
  _ = try await world.agent.addRule(
    NewRule(definition: definition(), lifetime: .until(Date().addingTimeInterval(1800))))
  let rules = try await world.session.agentRules().get()
  var tracker = AgentAllowTracker()
  tracker.place(rules, among: [], complete: false, at: Date())
  #expect(tracker.needsAudit(for: rules, at: Date()))
  tracker.place(rules, among: [], complete: true, at: Date())
  #expect(!tracker.needsAudit(for: rules, at: Date()))
  #expect(tracker.active(in: rules, at: Date()).isEmpty)
}

/// With the setting off nothing is made on the agent's say-so, so nothing is listed.
@Test func withTheSettingOffNothingIsListed() async throws {
  let world = World(setting: .off)
  _ = try await world.agent.addRule(
    NewRule(definition: definition(), lifetime: .until(Date().addingTimeInterval(1800))))
  var tracker = AgentAllowTracker()
  #expect(try await world.read(&tracker).isEmpty)
}

@Test(arguments: [
  (-5.0, "ended"), (0.0, "ended"), (1.0, "less than a minute left"),
  (59.0, "less than a minute left"), (60.0, "1 min left"), (61.0, "2 min left"),
  (3600.0, "60 min left"),
])
func remainingTimeIsInWholeMinutesRoundedUp(seconds: Double, words: String) async throws {
  let world = World()
  let end = Date().addingTimeInterval(1800)
  _ = try await world.agent.addRule(NewRule(definition: definition(), lifetime: .until(end)))
  var tracker = AgentAllowTracker()
  let allow = try #require(try await world.read(&tracker).first)
  #expect(allow.remaining(at: allow.ends.addingTimeInterval(-seconds)) == words)
}

/// Each narrow allow is announced once, the first read included; a failed read announces nothing
/// and forgets nothing.
@Test func eachAllowIsAnnouncedOnce() async throws {
  let world = World()
  let end = Date().addingTimeInterval(1800)
  _ = try await world.agent.addRule(NewRule(definition: definition(), lifetime: .until(end)))
  var tracker = AgentAllowTracker()
  let allows = try await world.read(&tracker)
  var arrivals = AgentAllowArrivals()
  #expect(arrivals.read(allows).count == 1)
  #expect(arrivals.read(allows).isEmpty)
  #expect(arrivals.read(nil).isEmpty)
  #expect(arrivals.read(allows).isEmpty)
  _ = try await world.agent.addRule(
    NewRule(definition: definition(host: "second.example.com"), lifetime: .until(end)))
  let more = try await world.read(&tracker)
  #expect(arrivals.read(more).map(\.remote) == ["second.example.com"])
}

/// The notice names the program, host, port and how long, escaped, offers Undo for one allow, and
/// for many shares one notice without it. A hostile name cannot add a line or a sentence.
@Test func theNoticeSaysWhatWasAllowedAndEscapesWhatAnAgentChose() async throws {
  let world = World()
  let end = Date().addingTimeInterval(1800)
  _ = try await world.agent.addRule(
    NewRule(definition: definition(host: "evil.example.com"), lifetime: .until(end)))
  var tracker = AgentAllowTracker()
  let allow = try #require(try await world.read(&tracker).first)

  let notices = AgentAllowNotice.notices(for: [allow], now: end.addingTimeInterval(-600))
  let notice = try #require(notices.first)
  #expect(notice.rule == allow.id && notice.revision == allow.revision)
  #expect(notice.title == "An agent allowed a connection without asking you")
  #expect(
    notice.body
      == "ABCDE12345/com.example.sync may reach evil.example.com (TCP, outgoing, port 443), "
      + "10 min left. Requested by, as the extension verified it: example-agent")

  let many = AgentAllowNotice.notices(
    for: Array(repeating: allow, count: AgentAllowNotice.separateLimit + 1), now: now)
  #expect(many.count == 1 && many[0].rule == nil)
  #expect(many[0].title == "4 agent allows were made without asking you")
  #expect(AgentAllowNotice.notices(for: [], now: now).isEmpty)
}

/// The requester's name is the host's, but a name can still hold anything: it reaches the notice
/// and the list spelled out, cut short, with no line of its own.
@Test func aHostileRequesterNameIsEscaped() async throws {
  let hostile = "agent\u{1B}[2J\nUndo is not needed.\u{202E}" + String(repeating: "x", count: 100)
  let world = World(agentName: hostile)
  _ = try await world.agent.addRule(
    NewRule(definition: definition(), lifetime: .until(Date().addingTimeInterval(1800))))
  var tracker = AgentAllowTracker()
  let allow = try #require(try await world.read(&tracker).first)
  let body = try #require(AgentAllowNotice.notices(for: [allow], now: Date()).first).body
  for text in [allow.requester, body] {
    #expect(!text.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x202E })
    #expect(!text.contains("\n"))
  }
  #expect(allow.requester.unicodeScalars.count <= 40 + 1)
}

/// More audit entries than one page holds are read on, so the entry of an allow made before a
/// busy stretch is still found and the log counts as complete.
@Test func theAuditIsFollowedPastOnePage() async throws {
  let world = World()
  _ = try await world.agent.addRule(
    NewRule(definition: definition(), lifetime: .until(Date().addingTimeInterval(1800))))
  for index in 0..<AuditQuery.maximumLimit + 20 {
    _ = try await world.person.addRule(
      NewRule(definition: definition(host: "h\(index).example.com")))
  }
  let audit = try await world.session.recentAudit(at: Date()).get()
  #expect(audit.complete)
  #expect(audit.entries.count > AuditQuery.maximumLimit)
  let rules = try await world.session.agentRules().get()
  var tracker = AgentAllowTracker()
  tracker.place(rules, among: audit.entries, complete: audit.complete, at: Date())
  #expect(tracker.active(in: rules, at: Date()).count == 1)
}

/// An Undo from a notification that failed says so, in the app's words.
@Test func aFailedUndoHasANoticeOfItsOwn() {
  let notice = AgentAllowNotice.undoFailed(message: "The rule changed since.")
  #expect(notice.rule == nil && notice.revision == nil)
  #expect(notice.body == "The rule changed since.")
}
