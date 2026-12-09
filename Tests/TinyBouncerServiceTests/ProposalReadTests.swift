import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private let start = Date(timeIntervalSince1970: 1_790_000_000)

private func record(
  _ number: Int, createdAt seconds: TimeInterval, status: ProposalStatus = .pending
) -> ProposalRecord {
  ProposalRecord(
    id: TestIDs.id(number),
    changes: [
      .addRule(
        NewRule(
          definition: sampleDefinition(
            action: .allow, remote: .host(DNSName("host\(number).example.com")))))
    ],
    rationale: "Proposal \(number)", requester: Caller(role: .agent, name: "example-agent"),
    createdAt: start + seconds, expiresAt: start + seconds + Proposal.lifetime, status: status,
    resolvedBy: status == .pending ? nil : "person",
    resolvedAt: status == .pending ? nil : start + seconds + 60)
}

private let oldest = record(30, createdAt: 0, status: .rejected)
private let sameSecondLowerID = record(10, createdAt: 100)
private let sameSecondHigherID = record(20, createdAt: 100, status: .approved)
private let newest = record(5, createdAt: 200)

private func ids(_ result: Result<ControlResponse, ControlError>) -> [UUID]? {
  guard case .success(.proposals(let proposals)) = result else { return nil }
  return proposals.map(\.id)
}

/// Oldest first, the same second by id, whatever order the service holds them in; a reader may
/// list them, and a query narrows them by status.
@Test(arguments: [
  (ProposalQuery(), [oldest, sameSecondLowerID, sameSecondHigherID, newest]),
  (ProposalQuery(status: .pending), [sameSecondLowerID, newest]),
  (ProposalQuery(status: .approved), [sameSecondHigherID]),
  (ProposalQuery(status: .rejected), [oldest]),
  (ProposalQuery(status: .expired), []),
])
func proposalsListInAStableOrder(query: ProposalQuery, expected: [ProposalRecord]) async throws {
  let service = ServiceUnderTest(
    proposals: [newest, sameSecondHigherID, oldest, sameSecondLowerID])
  service.clock.set(start + 300)
  #expect(
    ids(try await service.send(.listProposals(query), as: .reader)) == expected.map(\.id))
}

@Test func aProposalIsReadByID() async throws {
  let service = ServiceUnderTest(proposals: [oldest, newest])
  service.clock.set(start + 300)
  #expect(
    try await service.send(.getProposal(id: oldest.id), as: .reader)
      == .success(.proposal(oldest.proposal)))
  #expect(
    try await service.send(.getProposal(id: TestIDs.id(99)), as: .reader)
      == .failure(.notFound))
}

/// A pending proposal is pending until the second before `expiresAt` and expired from that very
/// moment on, in a list, a query and a read alike. One already resolved stays as it was.
@Test func pendingProposalsExpireExactlyAtExpiresAt() async throws {
  let pending = record(1, createdAt: 0)
  let approved = record(2, createdAt: 0, status: .approved)
  let service = ServiceUnderTest(proposals: [pending, approved])
  func status(of record: ProposalRecord) async throws -> Open<ProposalStatus>? {
    guard
      case .success(.proposal(let proposal)) = try await service.send(
        .getProposal(id: record.id), as: .reader)
    else { return nil }
    return proposal.status
  }

  service.clock.set(pending.expiresAt - 1)
  #expect(try await status(of: pending) == .known(.pending))
  #expect(
    ids(try await service.send(.listProposals(ProposalQuery(status: .pending)), as: .reader))
      == [pending.id])

  service.clock.set(pending.expiresAt)
  #expect(try await status(of: pending) == .known(.expired))
  #expect(try await status(of: approved) == .known(.approved))
  #expect(
    ids(try await service.send(.listProposals(ProposalQuery(status: .expired)), as: .reader))
      == [pending.id])
  #expect(
    ids(try await service.send(.listProposals(ProposalQuery(status: .pending)), as: .reader))
      == [])

  // Expiry is kept: a clock set back does not bring the proposal back to approve.
  service.clock.set(pending.expiresAt - 3600)
  #expect(try await status(of: pending) == .known(.expired))
}
