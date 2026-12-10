import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let agent = Caller(role: .agent, name: "example-agent")
private let person = Caller(role: .editor, name: "person")
private let start = TestClock.start.wholeSeconds
/// A pause that will not end while a test runs.
private let longPause = FilterState.paused(until: start + 86_400)

extension ServiceUnderTest {
  /// The audit log, newest first.
  fileprivate func audit() async throws -> [AuditEntry] {
    guard
      case .success(.audit(let entries, _)) = try await send(
        .listAudit(AuditQuery(limit: AuditQuery.maximumLimit)), as: .reader)
    else { throw ControlError.undecodableAnswer }
    return entries
  }
}

/// A pause lets everything through, so an agent's pause waits for a person and the filter keeps
/// running; a person's pause starts at once and ends the given minutes later, in whole seconds.
@Test func anAgentProposesAPauseAndAPersonPausesAtOnce() async throws {
  let service = ServiceUnderTest()
  #expect(
    try await service.send(.pauseFilter(minutes: 30, dryRun: true), as: agent)
      == .success(.change(.wouldPropose(.widening))))
  guard
    case .success(.change(let filed)) = try await service.send(
      .pauseFilter(minutes: 30, rationale: "Installing an update"), as: agent)
  else {
    Issue.record("The pause was not filed")
    return
  }
  #expect(filed.status == .known(.proposed))
  #expect(filed.proposal?.changes == [.known(.pauseFilter(minutes: 30))])
  #expect(try await service.status().filter == .known(.running))

  guard
    case .success(.change(let paused)) = try await service.send(
      .pauseFilter(minutes: 30), as: person)
  else {
    Issue.record("The filter was not paused")
    return
  }
  let expected = FilterState.paused(until: start + 1800)
  #expect(paused == .applied(filter: expected, auditID: paused.auditID))
  #expect(try await service.status().filter == .known(expected))
}

/// Pausing a paused filter sets a new end, sooner or later, and records both.
@Test func aPauseReplacesTheEndOfOneThatIsOn() async throws {
  let service = ServiceUnderTest()
  _ = try await service.send(.pauseFilter(minutes: 60), as: person)
  _ = try await service.send(.pauseFilter(minutes: 5), as: person)
  #expect(try await service.status().filter == .known(.paused(until: start + 300)))
  let newest = try #require(try await service.audit().first)
  #expect(newest.beforeFilter == .known(.paused(until: start + 3600)))
  #expect(newest.afterFilter == .known(.paused(until: start + 300)))
}

/// Resuming can only take traffic away, so an agent resumes at once, and the entry keeps the
/// filter before and after.
@Test func anAgentResumesAPausedFilterAtOnce() async throws {
  let service = ServiceUnderTest(filter: longPause)
  #expect(
    try await service.send(.resumeFilter(dryRun: true), as: agent)
      == .success(.change(.wouldApply(.tightening))))
  #expect(try await service.status().filter == .known(longPause))
  guard case .success(.change(let outcome)) = try await service.send(.resumeFilter(), as: agent)
  else {
    Issue.record("The filter was not resumed")
    return
  }
  #expect(outcome == .applied(filter: .running, auditID: outcome.auditID))
  #expect(try await service.status().filter == .known(.running))
  #expect(
    try await service.audit() == [
      AuditEntry(
        id: try #require(outcome.auditID), at: start,
        actor: AuditActor(identity: agent.identity, role: .agent), action: .resumeFilter,
        result: .applied, beforeFilter: longPause, afterFilter: .running)
    ])
}

/// A pause out of range, a pause of a filter that is off and a resume of one that is not paused
/// are refused, dry run or not, for every role that may ask, and record nothing.
@Test(arguments: [false, true])
func whatCannotBePausedOrResumedIsRefused(dryRun: Bool) async throws {
  let range = ControlError.invalidRequest(reason: "minutes must be from 1 to 1440")
  let notPaused = ControlError.invalidRequest(reason: "the filter is not paused")
  let cases: [(FilterState, ControlRequest, ControlError)] = [
    (.running, .pauseFilter(minutes: 0, dryRun: dryRun), range),
    (.running, .pauseFilter(minutes: -30, dryRun: dryRun), range),
    (.running, .pauseFilter(minutes: 1441, dryRun: dryRun), range),
    (
      .off, .pauseFilter(minutes: 30, dryRun: dryRun),
      .invalidRequest(reason: "the filter is off, so there is nothing to pause")
    ),
    (.running, .resumeFilter(dryRun: dryRun), notPaused),
    (.off, .resumeFilter(dryRun: dryRun), notPaused),
  ]
  for (filter, request, error) in cases {
    let service = ServiceUnderTest(filter: filter)
    for role in [CallerRole.agent, .admin] {
      #expect(try await service.send(request, as: role) == .failure(error), "\(request)")
    }
    #expect(try await service.audit() == [])
    #expect(try await service.status().filter == .known(filter))
  }
}

/// A pause filed for a person runs its minutes from the approval, not from the request, and the
/// entry records the approval with the filter before and after.
@Test func aPauseFiledForAPersonStartsWhenApproved() async throws {
  let service = ServiceUnderTest()
  guard
    case .success(.change(let filed)) = try await service.send(
      .pauseFilter(minutes: 30), as: agent),
    let proposal = filed.proposal
  else {
    Issue.record("The pause was not filed")
    return
  }
  service.clock.advance(by: 600)
  guard
    case .success(.resolution(let resolution)) = try await service.send(
      .approveProposal(id: proposal.id), as: person)
  else {
    Issue.record("The proposal was not approved")
    return
  }
  let expected = FilterState.paused(until: start + 600 + 1800)
  #expect(resolution.rules == [])
  #expect(try await service.status().filter == .known(expected))
  #expect(
    try await service.audit().first
      == AuditEntry(
        id: try #require(resolution.auditID), at: start + 600,
        actor: AuditActor(identity: person.identity, role: .editor), action: .approveProposal,
        result: .applied, proposalID: proposal.id, beforeFilter: .running, afterFilter: expected))
}

/// A pause is on until the second it ends. The first request at or after that second, a read
/// included, records that it ended, as the service's own doing; later requests record nothing.
@Test func theServiceRecordsTheEndOfAPauseOnTheNextRequest() async throws {
  let service = ServiceUnderTest()
  _ = try await service.send(.pauseFilter(minutes: 1), as: person)
  let end = start + 60
  service.clock.set(end - 0.25)
  #expect(try await service.status().filter == .known(.paused(until: end)))
  #expect(try await service.audit().count == 1)

  service.clock.set(end)
  #expect(try await service.status().filter == .known(.running))
  let entries = try await service.audit()
  #expect(entries.count == 2)
  #expect(
    entries.first
      == AuditEntry(
        id: try #require(entries.first?.id), at: end,
        actor: .service(session: ServiceUnderTest.serviceSession), action: .expirePause,
        result: .expired, beforeFilter: .paused(until: end), afterFilter: .running))
  service.clock.advance(by: 3600)
  #expect(try await service.audit().count == 2)
  #expect(
    try await service.send(.resumeFilter(), as: agent)
      == .failure(.invalidRequest(reason: "the filter is not paused")))
}

/// A store that refuses every commit never makes a read fail: the service cannot record that a
/// pause ended, so it reads the filter as running and refuses to resume it, while a pause of its
/// own fails and changes nothing. Once the store works, the next request records the end, once.
@Test func readsSurviveAStoreThatRefusesToRecordTheEndOfAPause() async throws {
  let contents = TestStoreContents(StoredPolicy(filter: .paused(until: start + 60)))
  let service = try ServiceUnderTest(contents: contents)
  let stored = contents.current
  contents.fail(true)
  service.clock.advance(by: 120)

  #expect(try await service.status().filter == .known(.running))
  for dryRun in [true, false] {
    #expect(
      try await service.send(.resumeFilter(dryRun: dryRun), as: agent)
        == .failure(.invalidRequest(reason: "the filter is not paused")))
  }
  #expect(
    try await service.send(.pauseFilter(minutes: 30), as: person)
      == .failure(.storeUnavailable))
  #expect(contents.current == stored)
  #expect(contents.commitCount > 0, "nothing tried to record the end")

  contents.fail(false)
  let entries = try await service.audit()
  #expect(entries.map(\.action) == [.known(.expirePause)])
  #expect(contents.current.filter == .running)
  #expect(try await service.audit().count == 1)
}

/// A pause a store holds is the filter a service starts with; what a service sets is in the store
/// when it answers.
@Test func theStoredFilterSurvivesARestart() async throws {
  let contents = TestStoreContents(StoredPolicy(filter: longPause))
  let service = try ServiceUnderTest(contents: contents)
  #expect(try await service.status().filter == .known(longPause))

  _ = try await service.send(.resumeFilter(), as: agent)
  #expect(contents.current.filter == .running)
  #expect(try await ServiceUnderTest(contents: contents).status().filter == .known(.running))

  _ = try await service.send(.pauseFilter(minutes: 15), as: person)
  let paused = FilterState.paused(until: start + 900)
  #expect(contents.current.filter == paused)
  #expect(try await ServiceUnderTest(contents: contents).status().filter == .known(paused))
}
