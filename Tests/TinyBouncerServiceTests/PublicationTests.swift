import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

/// Every publication a service made, in order.
private final class Publications: Sendable {
  private let received = Mutex<[PolicyPublication]>([])

  var all: [PolicyPublication] { received.withLock { $0 } }

  func record(_ publication: PolicyPublication) {
    received.withLock { $0.append(publication) }
  }
}

private let start = TestClock.start
private let person = Caller(role: .editor, name: "person")

/// The connection `sampleDefinition` covers.
private let connection = ConnectionAttempt(
  process: ProcessIdentity(codeID: CodeID("ABCDE12345/com.example.app")!, path: nil), owner: .me,
  remoteHostname: "example.com", port: 443, protocol: .tcp, direction: .outgoing)

private func verdict(_ publication: PolicyPublication?) -> Evaluation.Verdict? {
  publication?.snapshot.evaluate(connection, at: start).verdict
}

private func service(
  rules: [Rule] = [], mode: OperationMode = .silentAllow, contents: TestStoreContents? = nil,
  publications: Publications
) -> ServiceUnderTest {
  let state = PolicyState(
    rules: rules, filter: .running, mode: mode, extensionHealth: .healthy,
    productVersion: "0.1.0")
  let clock = TestClock()
  let ids = TestIDs()
  let publish: @Sendable (PolicyPublication) -> Void = { publications.record($0) }
  if let contents {
    return ServiceUnderTest(
      service: PolicyService(
        state: state, store: SharedTestStore(contents), now: { clock.now }, newID: { ids.next() },
        publish: publish))
  }
  return ServiceUnderTest(
    service: PolicyService(
      state: state, now: { clock.now }, newID: { ids.next() }, publish: publish))
}

/// The filter has a policy from the moment the service exists: generation 0, the rules it started
/// with, and no store issue.
@Test func aServicePublishesItsPolicyAtStart() {
  let publications = Publications()
  let denyRule = Rule(
    id: TestIDs.id(901), definition: sampleDefinition(action: .deny), lifetime: .forever,
    enabled: true, origin: .user, createdBy: "person", createdAt: start)
  _ = service(rules: [denyRule], publications: publications)

  #expect(publications.all.count == 1)
  #expect(publications.all.first?.snapshot.generation == 0)
  #expect(publications.all.first?.storeIssue == nil)
  #expect(verdict(publications.all.first) == .deny)
}

/// Each committed change to the rules, the mode or the filter is published before the request is
/// answered, with the next generation; reads, dry runs and changes that do not reach the filter
/// publish nothing.
@Test func committedChangesArePublishedBeforeTheAnswer() async throws {
  let publications = Publications()
  let service = service(publications: publications)

  _ = try await service.send(.listRules(RuleQuery()), as: .reader)
  _ = try await service.send(
    .addRule(NewRule(definition: sampleDefinition(action: .deny)), dryRun: true), as: person)
  let agentsOff = try await service.send(.setAgentAccess(.off), as: person)
  if case .failure(let error) = agentsOff { Issue.record("Agent access not switched: \(error)") }
  #expect(publications.all.count == 1)

  _ = try await service.send(
    .addRule(NewRule(definition: sampleDefinition(action: .deny))), as: person)
  #expect(publications.all.map(\.snapshot.generation) == [0, 1])
  #expect(verdict(publications.all.last) == .deny)

  _ = try await service.send(.setMode(.silentDeny), as: person)
  _ = try await service.send(.pauseFilter(minutes: 30), as: person)
  #expect(publications.all.map(\.snapshot.generation) == [0, 1, 2, 3])
  #expect(verdict(publications.all.last) == .allow)
}

/// A change the store refuses is not in force, so the filter never sees it.
@Test func aChangeTheStoreRefusesIsNotPublished() async throws {
  let publications = Publications()
  let contents = TestStoreContents(StoredPolicy())
  let service = service(contents: contents, publications: publications)
  contents.fail(true)

  let result = try await service.send(
    .addRule(NewRule(definition: sampleDefinition(action: .deny))), as: person)

  #expect(result == .failure(.storeUnavailable))
  #expect(publications.all.count == 1)
  #expect(verdict(publications.all.last) == .allow)
}

/// A service that cannot load its store publishes once, with the issue and the degraded policy,
/// and never again, as it refuses every write.
@Test func aDegradedServicePublishesItsIssueOnce() async throws {
  let publications = Publications()
  let service = ServiceUnderTest(
    service: PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .silentDeny, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: UnloadableTestStore(.notOurs, holding: TestStoreContents(StoredPolicy())),
      publish: { publications.record($0) }))

  _ = try await service.send(.setMode(.silentAllow), as: person)

  #expect(publications.all.count == 1)
  #expect(publications.all.first?.storeIssue == .notOurs)
  #expect(verdict(publications.all.first) == .ask)
}
