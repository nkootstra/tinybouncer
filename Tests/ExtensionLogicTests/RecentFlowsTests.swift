import ExtensionLogic
import Foundation
import Identity
import Testing
import TinyBouncerCore

func flow(
  _ second: Int, verdict: FlowVerdict = .allow, hasHostname: Bool = true,
  identity: FlowIdentity = .pending, lookupMicroseconds: Int64? = nil
) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: TimeInterval(second)), direction: .outbound,
    socketProtocol: 6, remotePort: 443, hasHostname: hasHostname, verdict: verdict,
    identity: identity, lookupMicroseconds: lookupMicroseconds)
}

let resolvedApp = FlowIdentity.code(codeID: "ABCDE12345/com.example.app", anchor: "developerID")

@Test func recentFlowsKeepTheNewestUpToCapacityNewestFirst() {
  var flows = RecentFlows(capacity: 3)
  for second in 1...5 { flows.add(flow(second)) }
  #expect(flows.records.map(\.time.timeIntervalSince1970) == [5, 4, 3])
  #expect(flows.counters.flowsSeen == 5)
}

@Test func recentFlowsStartEmpty() {
  #expect(RecentFlows().records.isEmpty)
  #expect(RecentFlows().capacity == RecentFlows.defaultCapacity)
  #expect(RecentFlows(capacity: 0).capacity == 1)
}

@Test func countersCountDropsAndMissingHostnames() {
  var flows = RecentFlows(capacity: 2)
  flows.add(flow(1, verdict: .drop))
  flows.add(flow(2, hasHostname: false))
  flows.add(flow(3, verdict: .drop, hasHostname: false))
  #expect(flows.counters.flowsDropped == 2)
  #expect(flows.counters.hostnameMissing == 2)
}

@Test func aCompletedLookupFillsItsRecordAndCountsItsTime() {
  var flows = RecentFlows(capacity: 4)
  let first = flows.add(flow(1))
  let second = flows.add(flow(2))
  flows.complete(first, identity: resolvedApp, lookupMicroseconds: 1500)
  flows.complete(second, identity: resolvedApp, lookupMicroseconds: 500)
  #expect(flows.records.map(\.identity) == [resolvedApp, resolvedApp])
  #expect(flows.records.map(\.lookupMicroseconds) == [500, 1500])
  #expect(flows.counters.lookups == 2)
  #expect(flows.counters.lookupMicrosecondsTotal == 2000)
  #expect(flows.counters.lookupMicrosecondsMax == 1500)
  #expect(flows.counters.cacheHits == 0)
}

@Test func aCacheHitIsCountedWithoutATime() {
  var flows = RecentFlows()
  flows.add(flow(1, identity: resolvedApp))
  #expect(flows.counters.cacheHits == 1)
  #expect(flows.counters.lookups == 0)
}

/// A lookup that finishes after its record was evicted still counts, and changes no other record.
@Test func aLookupCompletedAfterEvictionOnlyCounts() {
  var flows = RecentFlows(capacity: 2)
  let evicted = flows.add(flow(1))
  flows.add(flow(2))
  flows.add(flow(3))
  flows.complete(evicted, identity: .issue("lookupFailed(100001)"), lookupMicroseconds: 10)
  #expect(flows.records.map(\.identity) == [.pending, .pending])
  #expect(flows.counters.failures == ["lookupFailed(100001)": 1])
  flows.complete(99, identity: resolvedApp, lookupMicroseconds: 10)
  #expect(flows.records.map(\.identity) == [.pending, .pending], "a sequence never handed out")
}

@Test func failuresAreCountedByKind() {
  var flows = RecentFlows()
  let refusals = (0..<3).map { flows.add(flow($0)) }
  for sequence in refusals {
    flows.complete(sequence, identity: .issue("lookupFailed(100001)"), lookupMicroseconds: 20)
  }
  flows.add(flow(4, identity: .noToken))
  flows.add(flow(5, identity: .skipped))
  flows.complete(flows.add(flow(6)), identity: .gone, lookupMicroseconds: 5)
  #expect(flows.counters.failures == ["lookupFailed(100001)": 3, "noToken": 1, "gone": 1])
  #expect(flows.counters.lookupsSkipped == 1)
  #expect(flows.counters.lookups == 4, "no token and skipped are not lookups")
}

@Test func failureKindsAreBounded() {
  var flows = RecentFlows(capacity: 1)
  let kinds = FlowCounters.maximumFailureKeys + 5
  for status in 0..<kinds {
    flows.add(flow(status, identity: .issue("lookupFailed(\(status))"), lookupMicroseconds: 1))
  }
  #expect(flows.counters.failures.count == FlowCounters.maximumFailureKeys + 1)
  #expect(flows.counters.failures[FlowCounters.otherFailures] == 5)
}

@Test(arguments: [
  (Resolution.gone, FlowIdentity.gone),
  (.failed(.processGone), .gone),
  (.failed(.tokenMissing), .noToken),
  (.failed(.lookupFailed(status: 100_001)), .issue("lookupFailed(100001)")),
  (.failed(.signatureInvalid), .issue("signatureInvalid")),
  (
    .resolved(
      CodeIdentity(
        anchor: .developerID, signingID: "com.example.app", teamID: "ABCDE12345", cdhash: nil),
      .kernelOnly),
    .code(codeID: "ABCDE12345/com.example.app", anchor: "developerID")
  ),
  (
    .resolved(
      CodeIdentity(anchor: .unsigned, signingID: nil, teamID: nil, cdhash: nil), .kernelOnly),
    .code(codeID: nil, anchor: "unsigned")
  ),
])
func identityFromAResolution(resolution: Resolution, identity: FlowIdentity) {
  #expect(FlowIdentity(resolution) == identity)
}

@Test func dropOldestQueueDropsTheOldestWhenFull() {
  var queue = DropOldestQueue<Int>(capacity: 2)
  #expect(queue.push(1) == nil)
  #expect(queue.push(2) == nil)
  #expect(queue.push(3) == 1)
  #expect(queue.count == 2)
  #expect(queue.pop() == 2)
  #expect(queue.pop() == 3)
  #expect(queue.pop() == nil)
  #expect(queue.isEmpty)
  #expect(DropOldestQueue<Int>(capacity: 0).capacity == 1)
}
