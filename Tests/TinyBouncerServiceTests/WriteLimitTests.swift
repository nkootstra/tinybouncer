import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let agent = Caller(role: .agent, name: "example-agent", session: TestIDs.id(2001))

/// A deny rule for `number.example`, which an agent may add on its own.
private func deny(_ number: Int) -> NewRule {
  NewRule(
    definition: sampleDefinition(action: .deny, remote: .domain(DNSName("n\(number).example"))))
}

/// Sends `count` writes from `caller`, alternating real adds, dry runs and widening proposals,
/// numbered from `first`, and returns what each got.
private func write(
  _ count: Int, from first: Int = 0, as caller: Caller, to service: ServiceUnderTest
) async throws -> [Result<ControlResponse, ControlError>] {
  var results: [Result<ControlResponse, ControlError>] = []
  for number in first..<(first + count) {
    let request: ControlRequest =
      switch number % 3 {
      case 0: .addRule(deny(number))
      case 1: .addRule(deny(number), dryRun: true)
      default: .setMode(.silentAllow)
      }
    results.append(try await service.send(request, as: caller))
  }
  return results
}

private func isRateLimited(_ result: Result<ControlResponse, ControlError>) -> Bool {
  if case .failure(.rateLimited) = result { true } else { false }
}

private func auditEntries(of service: ServiceUnderTest) async throws -> [AuditEntry] {
  guard
    case .success(.audit(let entries, _)) = try await service.send(
      .listAudit(AuditQuery(limit: AuditQuery.maximumLimit)), as: .reader)
  else { throw ControlError.undecodableAnswer }
  return entries
}

/// Thirty writes a minute, dry runs and proposals included, then the next is refused with when
/// to try again, rounded up to a whole second, and changes nothing. Reads still answer. Waiting
/// until then is enough. Checked by hand to fail when the limit is 31, or dry runs are not counted.
@Test func anAgentMakesThirtyWritesAMinute() async throws {
  let service = ServiceUnderTest()
  let admitted = try await write(30, as: agent, to: service)
  #expect(!admitted.contains(where: isRateLimited))
  service.clock.advance(by: 10)
  let rules = try await service.rules()
  let refused = try await service.send(.addRule(deny(1000)), as: agent)
  // The first write was at the start, x.75 seconds: a minute later, rounded up, is 50.25 s away.
  let retryAt = Date(
    timeIntervalSince1970: (TestClock.start + 60).timeIntervalSince1970.rounded(.up))
  #expect(refused == .failure(.rateLimited(retryAt: retryAt, retryAfter: 51)))
  #expect(try await service.send(.addRule(deny(1000), dryRun: true), as: agent) == refused)
  #expect(try await service.rules() == rules)
  #expect(try await service.status().mode == .known(.alert))

  // Rounded up, retryAt is never early: the window ends a minute after the first write exactly.
  service.clock.set(TestClock.start + 60 - 0.001)
  #expect(isRateLimited(try await service.send(.addRule(deny(1000)), as: agent)))
  service.clock.set(TestClock.start + 60)
  #expect(!isRateLimited(try await service.send(.addRule(deny(1000)), as: agent)))
}

/// Refused calls do not count: an agent that keeps calling while refused gets in as soon as its
/// oldest write is a minute old, and from then on as fast as its writes age out. Checked by hand
/// to fail when every refused call is counted too.
@Test func callingWhileRefusedDoesNotProlongTheWait() async throws {
  let service = ServiceUnderTest()
  _ = try await write(30, as: agent, to: service)
  for _ in 0..<59 {
    service.clock.advance(by: 1)
    #expect(isRateLimited(try await service.send(.addRule(deny(500)), as: agent)))
  }
  service.clock.advance(by: 1)
  #expect(!isRateLimited(try await service.send(.addRule(deny(500)), as: agent)))
}

/// The limit is per kind of caller as the host identified it, not per connection: a new session
/// of the same kind, name and user shares the budget (a command run in a loop is one caller), while
/// another name, kind, user or role has its own, and a different claim from the same caller does
/// not. People (`editor` and `admin`) are never limited. Checked by hand to fail when the key
/// takes in the session, leaves out the user, or takes in the claim.
@Test func theLimitIsPerKindOfCallerAndSparesPeople() async throws {
  let alice = CallerIdentity.User(id: 501, name: "example-user")
  let bob = CallerIdentity.User(id: 502, name: "other-user")
  func caller(
    _ kind: CallerIdentity.Kind, _ name: String, _ session: Int, user: CallerIdentity.User?,
    role: CallerRole = .agent
  ) -> Caller {
    Caller(
      role: role,
      identity: CallerIdentity(kind: kind, name: name, session: TestIDs.id(session), user: user))
  }
  let base = caller(.mcp, "tinybouncer-mcp", 2101, user: alice)
  // (who, shares the budget with `base`)
  let table: [(Caller, Bool)] = [
    (caller(.mcp, "tinybouncer-mcp", 2102, user: alice), true),
    (caller(.mcp, "tinybouncer-mcp", 2103, user: alice), true),
    (caller(.mcp, "tinybouncer-mcp", 2104, user: bob), false),
    (caller(.mcp, "tinybouncer-mcp", 2105, user: nil), false),
    (caller(.mcp, "other-mcp", 2106, user: alice), false),
    (caller(.cli, "tinybouncer-mcp", 2107, user: alice), false),
    (caller(.mcp, "tinybouncer-mcp", 2108, user: alice, role: .operator), false),
  ]
  for (other, shares) in table {
    let service = ServiceUnderTest()
    _ = try await write(30, as: base, to: service)
    let result = try await service.send(.addRule(deny(100)), as: other)
    #expect(isRateLimited(result) == shares, "\(other.identity)")
  }
  // A new session of one kind keeps the count: thirty writes spread over thirty connections.
  let service = ServiceUnderTest()
  for session in 0..<30 {
    let each = caller(.cli, "tinybouncer", 3000 + session, user: alice)
    #expect(!isRateLimited(try await service.send(.addRule(deny(session)), as: each)))
  }
  let next = caller(.cli, "tinybouncer", 3999, user: alice)
  #expect(isRateLimited(try await service.send(.addRule(deny(500)), as: next)))
  // And a claim does not change who it is.
  let claimed = try await service.send(
    .addRule(deny(501)), as: next, claiming: ClaimedClient(name: "another-agent", version: "1"))
  #expect(isRateLimited(claimed))
  // The window slides for the shared budget as before.
  service.clock.advance(by: 60)
  #expect(!isRateLimited(try await service.send(.addRule(deny(502)), as: next)))
  for role in [CallerRole.editor, .admin] {
    let person = Caller(role: role, name: "person", session: TestIDs.id(2004))
    let results = try await write(100, from: 300, as: person, to: service)
    #expect(!results.contains(where: isRateLimited), "\(role)")
  }
}

/// The limit comes after the role check and before everything the write gate and the write
/// steps check: a reader is told its role, an agent over the limit is told to wait even for a
/// request that would be refused for its text.
@Test func theLimitComesAfterTheRoleAndBeforeTheGate() async throws {
  let service = ServiceUnderTest()
  _ = try await write(30, as: agent, to: service)
  let reader = Caller(role: .reader, name: "example-agent", session: agent.identity.session)
  #expect(
    try await service.send(.addRule(deny(1)), as: reader)
      == .failure(.notPermitted(requiredRole: .known(.agent))))
  let tooLong = String(repeating: "x", count: Proposal.maximumRationaleLength + 1)
  #expect(isRateLimited(try await service.send(.addRule(deny(1), rationale: tooLong), as: agent)))
  #expect(isRateLimited(try await service.send(.setMode(.alert), as: agent)))
}

/// One audit entry when a caller reaches the limit, then none for a minute however often it is
/// refused, so a caller in a loop cannot push real history out of the log; a minute later, still
/// refused, one more. Over five minutes of a call every second, with only its admitted writes and
/// a handful of limit entries recorded. Checked by hand to fail when every refusal is recorded.
@Test func reachingTheLimitIsRecordedOnceAMinute() async throws {
  let service = ServiceUnderTest()
  let claim = ClaimedClient(name: "looping-agent", version: "1")
  var refusals = 0
  var refusedAt: [Date] = []
  for second in 0..<300 {
    // Bursts: 40 calls at the start of each minute, then one a second.
    let calls = second.isMultiple(of: 60) ? 40 : 1
    for call in 0..<calls {
      let result = try await service.send(
        .addRule(deny(second * 100 + call), dryRun: true), as: agent, claiming: claim)
      if isRateLimited(result) {
        refusals += 1
        refusedAt.append(service.clock.now)
      }
    }
    service.clock.advance(by: 1)
  }
  let limited = try await auditEntries(of: service).filter { $0.result == .known(.rateLimited) }
  #expect(refusals > 200)
  // A minute apart at least, and only for minutes in which the agent was refused.
  #expect(limited.count == 5)
  let times = limited.map(\.at).sorted()
  for (earlier, later) in zip(times, times.dropFirst()) {
    #expect(later.timeIntervalSince(earlier) >= 60)
  }
  let first = try #require(limited.last)
  #expect(first.action == .known(.addRule))
  #expect(first.actor == AuditActor(identity: agent.identity, role: .agent, claimedClient: claim))
  #expect(first.at == refusedAt[0].wholeSecondsForTest)
  #expect(first.ruleID == nil && first.proposalID == nil && first.after == nil)
}

/// A clock set back leaves times in the future; they are dropped rather than keeping the caller
/// out until the clock catches up.
@Test func aClockSetBackDoesNotLockACallerOut() async throws {
  let service = ServiceUnderTest()
  _ = try await write(30, as: agent, to: service)
  #expect(isRateLimited(try await service.send(.addRule(deny(1)), as: agent)))
  service.clock.advance(by: -3600)
  #expect(!isRateLimited(try await service.send(.addRule(deny(1)), as: agent)))
}

/// Recording the limit is a commit of its own; when the store refuses it, the caller is still
/// told to wait, not that the store failed, and nothing else reaches the store.
@Test func aStoreThatRefusesTheEntryStillRefusesTheCaller() async throws {
  let contents = TestStoreContents(StoredPolicy())
  let service = try ServiceUnderTest(contents: contents)
  _ = try await write(30, as: agent, to: service)
  let before = contents.current
  contents.fail(true)
  #expect(isRateLimited(try await service.send(.addRule(deny(1)), as: agent)))
  contents.fail(false)
  #expect(contents.current == before)
  #expect(isRateLimited(try await service.send(.addRule(deny(1)), as: agent)))
}

extension Date {
  /// Cut to whole seconds, as the audit log keeps times.
  fileprivate var wholeSecondsForTest: Date {
    Date(timeIntervalSinceReferenceDate: timeIntervalSinceReferenceDate.rounded(.down))
  }
}
