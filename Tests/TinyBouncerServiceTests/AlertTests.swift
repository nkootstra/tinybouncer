import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = TestClock.start
private let app = CodeID("ABCDE12345/com.example.app")!
private let person = Caller(role: .admin, name: "app")

/// What the service told its host, in order: a publication of the policy, an answered alert.
private final class Events: Sendable {
  private let received = Mutex<[String]>([])
  private let outcomes = Mutex<[AlertOutcome]>([])

  var all: [String] { received.withLock { $0 } }
  var answered: [AlertOutcome] { outcomes.withLock { $0 } }

  func record(_ event: String) { received.withLock { $0.append(event) } }
  func record(_ outcome: AlertOutcome) {
    record("answered")
    outcomes.withLock { $0.append(outcome) }
  }
}

private struct Fixture {
  let events = Events()
  let clock = TestClock()
  let ids = TestIDs()
  let service: PolicyService

  init(rules: [Rule] = [], contents: TestStoreContents? = nil) async {
    let events = events
    let clock = clock
    let ids = ids
    let state = PolicyState(
      rules: rules, filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0")
    let publish: @Sendable (PolicyPublication) -> Void = { _ in events.record("published") }
    if let contents {
      service = PolicyService(
        state: state, store: SharedTestStore(contents), now: { clock.now },
        newID: { ids.next() }, publish: publish)
    } else {
      service = PolicyService(
        state: state, now: { clock.now }, newID: { ids.next() }, publish: publish)
    }
    await service.onAlertAnswered { events.record($0) }
  }

  func send(_ request: ControlRequest, as caller: Caller = person) async throws -> Result<
    ControlResponse, ControlError
  > {
    let reply = await service.handle(
      try JSONEncoder().encode(RequestEnvelope(request)), caller: caller)
    return try JSONDecoder().decode(ResponseEnvelope.self, from: reply).result
  }

  func alerts() async throws -> [ConnectionAlert] {
    guard case .success(.alerts(let alerts)) = try await send(.listAlerts) else { return [] }
    return alerts
  }

  func audit() async throws -> [AuditEntry] {
    guard case .success(.audit(let entries, _)) = try await send(.listAudit(AuditQuery())) else {
      return []
    }
    return entries
  }
}

private func alert(
  _ number: Int, hostname: String? = "api.example.com", port: UInt16 = 443,
  codeID: CodeID? = app, at offset: TimeInterval = 0
) -> ConnectionAlert {
  ConnectionAlert(
    id: TestIDs.id(800 + number), openedAt: start + offset, codeID: codeID, hostname: hostname,
    port: port)
}

private func choice(
  _ verdict: AlertVerdict = .allow, _ server: AlertServer = .thisHost,
  _ port: AlertPort = .thisPort, _ duration: AlertDuration = .always
) -> AlertChoice {
  AlertChoice(verdict: verdict, server: server, port: port, duration: duration)
}

private func answerRequest(
  _ number: Int, _ choice: AlertChoice, presence: Bool = false
) -> ControlRequest {
  .answerAlert(id: TestIDs.id(800 + number), answer: choice, presenceChecked: presence)
}

/// An allow narrow enough not to need the person.
private let narrow = AlertChoice(
  verdict: .allow, server: .thisHost, port: .thisPort, duration: .hours(1))

private func outcome(_ result: Result<ControlResponse, ControlError>) -> AlertOutcome? {
  if case .success(.answered(let outcome)) = result { outcome } else { nil }
}

/// The service lists what the extension told it, oldest first, replaces an alert by its id and
/// forgets one withdrawn.
@Test func theServiceListsTheAlertsItIsToldAbout() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(2, at: 10))
  await fixture.service.registerAlert(alert(1, at: 5))
  var again = alert(2, at: 10)
  again.waiting = 4
  await fixture.service.registerAlert(again)
  #expect(try await fixture.alerts().map(\.id) == [TestIDs.id(801), TestIDs.id(802)])
  #expect(try await fixture.alerts().last?.waiting == 4)
  await fixture.service.withdrawAlert(TestIDs.id(801))
  #expect(try await fixture.alerts().map(\.id) == [TestIDs.id(802)])
}

/// Text from the program is cut to what the wire allows, and the service keeps a bounded number.
@Test func theServiceBoundsWhatItKeeps() async throws {
  let fixture = await Fixture()
  var long = alert(1, hostname: String(repeating: "a", count: 400))
  long.issues = (0..<20).map { _ in String(repeating: "x", count: 500) }
  long.path = String(repeating: "p", count: 3000)
  await fixture.service.registerAlert(long)
  let kept = try #require(try await fixture.alerts().first)
  #expect(kept.hostname?.unicodeScalars.count == DescribedConnection.maximumHostnameLength)
  #expect(kept.path?.unicodeScalars.count == DescribedConnection.maximumProcessLength)
  #expect(kept.issues.count == ConnectionAlert.maximumIssues)
  #expect(kept.issues.allSatisfy { $0.unicodeScalars.count == ConnectionAlert.maximumIssueLength })

  for number in 2...PolicyService.maximumAlerts {
    #expect(await fixture.service.registerAlert(alert(number)))
  }
  #expect(await fixture.service.registerAlert(alert(1_000)) == false)
  #expect(await fixture.service.registerAlert(alert(5)), "an alert it keeps can still change")
  #expect(try await fixture.alerts().count == PolicyService.maximumAlerts)
}

/// Only `admin` lists or answers; anyone below is refused before the service looks at the alert,
/// and the alert stays.
@Test(arguments: [CallerRole.reader, .agent, .operator, .editor])
func belowAdminNothingIsListedOrAnswered(role: CallerRole) async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  let caller = Caller(role: role, name: "\(role)")
  #expect(
    try await fixture.send(.listAlerts, as: caller)
      == .failure(.notPermitted(requiredRole: .known(.admin))))
  #expect(
    try await fixture.send(answerRequest(1, choice(.deny, .thisHost, .thisPort, .once)), as: caller)
      == .failure(.notPermitted(requiredRole: .known(.admin))))
  #expect(try await fixture.alerts().count == 1)
  #expect(fixture.events.answered.isEmpty)
}

/// An answer makes the rule from the alert's facts through the gate, with origin `alert`,
/// publishes it, and only then tells the host which verdict the held flows get.
@Test func anAnswerMakesTheRulePublishesAndThenResumes() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  let result = try await fixture.send(
    answerRequest(1, choice(.allow, .thisHost, .thisPort, .hours(1))))

  let answered = try #require(outcome(result))
  let rule = try #require(answered.rule)
  #expect(answered.verdict == .allow && answered.outrankedBy == nil)
  #expect(rule.origin == .alert && rule.createdBy == "app" && rule.enabled)
  #expect(rule.lifetime == .until(start.wholeSecondsForTest + 3600))
  #expect(
    rule.definition
      == RuleDefinition(
        process: .codeID(app), owner: .me, remote: .host("api.example.com"),
        ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: .allow,
        priority: .normal))
  // One publication at start, one for the rule, and the host hears of it after.
  #expect(fixture.events.all == ["published", "published", "answered"])
  #expect(fixture.events.answered == [answered])
  #expect(try await fixture.alerts().isEmpty)
  #expect(try await fixture.send(answerRequest(1, narrow)) == .failure(.notFound))
  #expect(fixture.events.answered.count == 1, "the flows are resumed once")
}

/// The answer decides the next flow of its kind: the rule is in the policy the filter holds.
@Test func theNextFlowIsDecidedByTheNewRule() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  _ = try await fixture.send(answerRequest(1, choice(.deny, .anyServer, .anyPort, .always)))
  let verdict = try await fixture.send(
    .explainVerdict(
      connection: DescribedConnection(
        codeID: app, hostname: "other.example.org", port: 25)))
  guard case .success(.explanation(let explanation)) = verdict else {
    Issue.record("Not explained: \(verdict)")
    return
  }
  #expect(explanation.verdict == .known(.deny) && explanation.decidedBy == .known(.rule))
}

/// Once keeps no rule and publishes nothing, but the person's decision is recorded and the flows
/// are resumed with it.
@Test(arguments: [AlertVerdict.allow, .deny])
func onceMakesNoRuleButIsRecorded(verdict: AlertVerdict) async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  let result = try await fixture.send(
    answerRequest(1, choice(verdict, .anyServer, .anyPort, .once), presence: true))
  let answered = try #require(outcome(result))
  #expect(answered.rule == nil && answered.verdict == verdict)
  #expect(fixture.events.all == ["published", "answered"])
  let entry = try #require(try await fixture.audit().first)
  #expect(entry.action == .known(.answerAlert) && entry.result == .known(.applied))
  #expect(entry.ruleID == nil && entry.after == nil && entry.id == answered.auditID)
  #expect(entry.answered?.presenceChecked == true)
  #expect(entry.answered?.alert.id == TestIDs.id(801))
  #expect(try await fixture.rules().isEmpty)
}

/// One `answerAlert` entry per answer, with the alert, the choice, the verified caller and the
/// rule made; the write is not recorded a second time as an `addRule`.
@Test func anAnswerIsOneAuditEntry() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  let given = choice(.allow, .thisHost, .thisPort, .hours(2))
  let answered = try #require(outcome(try await fixture.send(answerRequest(1, given))))
  let entries = try await fixture.audit()
  #expect(entries.count == 1)
  let entry = try #require(entries.first)
  #expect(entry.action == .known(.answerAlert) && entry.id == answered.auditID)
  #expect(entry.ruleID == answered.rule?.id && entry.after == answered.rule)
  #expect(entry.actor.identity.name == "app" && entry.actor.role == .known(.admin))
  #expect(entry.answered?.choice == given && entry.answered?.presenceChecked == false)
  #expect(entry.answered?.alert.hostname == "api.example.com")
}

/// A broad allow needs the client to say the person was checked; without it nothing changes and
/// the alert stays open. A deny of the same breadth, and a narrow allow, do not.
@Test func aBroadAllowNeedsThePersonChecked() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  for broad in [
    choice(.allow, .wholeDomain), choice(.allow, .anyServer), choice(.allow, .thisHost, .anyPort),
    choice(.allow, .thisHost, .thisPort, .always),
    choice(.allow, .thisHost, .thisPort, .hours(25)),
  ] {
    let result = try await fixture.send(answerRequest(1, broad))
    guard case .failure(.invalidRequest) = result else {
      Issue.record("\(broad) answered \(result)")
      continue
    }
  }
  #expect(try await fixture.alerts().count == 1)
  #expect(try await fixture.rules().isEmpty && fixture.events.answered.isEmpty)
  #expect(try await fixture.audit().isEmpty)

  let checked = try await fixture.send(
    answerRequest(1, choice(.allow, .wholeDomain), presence: true))
  #expect(outcome(checked)?.rule?.definition.remote == .domain("example.com"))
  await fixture.service.registerAlert(alert(2, hostname: "b.example.org"))
  let deny = try await fixture.send(answerRequest(2, choice(.deny, .anyServer, .anyPort)))
  #expect(outcome(deny)?.rule?.definition.action == .deny)
  await fixture.service.registerAlert(alert(3, hostname: "c.example.net"))
  let narrow = try await fixture.send(
    answerRequest(3, choice(.allow, .thisHost, .thisPort, .hours(24))))
  #expect(outcome(narrow)?.rule != nil)
}

/// An answer that cannot become a rule is refused, and the alert stays so the person may answer
/// again.
@Test func anAnswerThatCannotBeARuleIsRefused() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1, codeID: nil))
  await fixture.service.registerAlert(alert(2, hostname: "localhost"))
  for number in [1, 2] {
    let result = try await fixture.send(
      answerRequest(number, choice(.allow, .wholeDomain), presence: true))
    guard case .failure(.invalidRequest) = result else {
      Issue.record("\(number) answered \(result)")
      continue
    }
  }
  #expect(try await fixture.alerts().count == 2)
  // Once needs no program, so an unidentified one can still be answered.
  let once = try await fixture.send(answerRequest(1, choice(.deny, .thisHost, .thisPort, .once)))
  #expect(outcome(once) != nil)
}

/// A rule with the answer's definition that exists already is not made twice; the answer names it
/// and the held flows still get the person's verdict.
@Test func anExistingRuleIsNamedNotMadeTwice() async throws {
  let fixture = await Fixture()
  await fixture.service.registerAlert(alert(1))
  await fixture.service.registerAlert(alert(2))
  let first = try #require(outcome(try await fixture.send(answerRequest(1, narrow), as: person)))
  let second = try #require(outcome(try await fixture.send(answerRequest(2, narrow))))
  #expect(second.rule?.id == first.rule?.id)
  #expect(try await fixture.rules().count == 1)
  #expect(fixture.events.all == ["published", "published", "answered", "answered"])
}

/// A rule that outranks the new one is named, and the held flows still get the person's verdict.
@Test func anOutrankingRuleIsNamed() async throws {
  let outranking = Rule(
    id: TestIDs.id(700),
    definition: RuleDefinition(
      process: .codeID(app), owner: .me, remote: .any, ports: .any, protocol: .any,
      direction: .both, action: .deny, priority: .high),
    lifetime: .forever, enabled: true, origin: .user, createdBy: "person", createdAt: start)
  let fixture = await Fixture(rules: [outranking])
  await fixture.service.registerAlert(alert(1))
  let answered = try #require(outcome(try await fixture.send(answerRequest(1, narrow))))
  #expect(answered.verdict == .allow)
  #expect(answered.rule != nil && answered.outrankedBy == outranking.id)
}

/// If the store cannot keep the answer, nothing is published or resumed, the alert stays, and
/// the person is told.
@Test func anAnswerTheStoreRefusesResumesNothing() async throws {
  let contents = TestStoreContents(
    StoredPolicy(rules: [], proposals: [], mode: .alert, filter: .running))
  let fixture = await Fixture(contents: contents)
  await fixture.service.registerAlert(alert(1))
  contents.fail(true)
  let refused = try await fixture.send(
    answerRequest(1, choice(.deny, .thisHost, .thisPort, .always)))
  #expect(refused == .failure(.storeUnavailable))
  #expect(fixture.events.all == ["published"])
  #expect(try await fixture.alerts().count == 1)
  contents.fail(false)
  #expect(
    outcome(try await fixture.send(answerRequest(1, choice(.deny, .thisHost, .thisPort, .always))))
      != nil)
}

extension Date {
  /// The date as a rule keeps it, whole seconds.
  fileprivate var wholeSecondsForTest: Date {
    Date(timeIntervalSince1970: timeIntervalSince1970.rounded(.down))
  }
}

extension Fixture {
  fileprivate func rules() async throws -> [Rule] {
    guard case .success(.rules(let rules)) = try await send(.listRules(RuleQuery())) else {
      return []
    }
    return rules
  }
}
