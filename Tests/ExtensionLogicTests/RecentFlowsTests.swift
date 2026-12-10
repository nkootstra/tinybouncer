import ExtensionLogic
import Foundation
import Identity
import Testing
import TinyBouncerCore

func flow(
  _ second: Int, verdict: FlowVerdict = .allow, hasHostname: Bool = true,
  identity: FlowIdentity = .pending, lookupMicroseconds: Int64? = nil,
  policy: PolicyOutcome? = nil
) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: TimeInterval(second)), direction: .outbound,
    socketProtocol: 6, remotePort: 443, hasHostname: hasHostname, verdict: verdict,
    identity: identity, lookupMicroseconds: lookupMicroseconds, policy: policy)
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

private let denyRuleID = UUID(uuidString: "00000000-0000-4000-8000-000000000009")!

private func denied(_ stage: EnforcementStage) -> PolicyOutcome {
  PolicyOutcome(
    verdict: .deny, ruleID: denyRuleID, reason: .denyRule, stage: stage, drops: stage == .enforce)
}

/// A deny rule counts as would-drop while shadowing and as dropped while enforcing, whether the
/// rules decided as the flow was added or once its lookup answered.
@Test func policyVerdictsAreCountedOnce() {
  var flows = RecentFlows(capacity: 4)
  flows.add(flow(1, policy: denied(.shadow)))
  let later = flows.add(flow(2))
  flows.settle(later, policy: denied(.enforce), verdict: .drop)
  flows.add(flow(3, policy: .allowed(.noPolicy, stage: .shadow)))
  #expect(flows.counters.policyWouldDrop == 1)
  #expect(flows.counters.policyDropped == 1)
  #expect(flows.counters.flowsDropped == 1)
  #expect(flows.records.map(\.verdict) == [.allow, .drop, .allow])
  #expect(flows.records[1].policy == denied(.enforce))

  // Settled after a lookup, the verdict it was added with stands and is not counted again.
  let shadowed = flows.add(flow(4, verdict: .drop))
  flows.settle(shadowed, policy: denied(.shadow))
  #expect(flows.counters.flowsDropped == 2)
  #expect(flows.counters.policyWouldDrop == 2)
  #expect(flows.records[0].verdict == .drop && flows.records[0].policy == denied(.shadow))
}

/// Settling a record already evicted still counts, and changes no other record.
@Test func aSettlementAfterEvictionOnlyCounts() {
  var flows = RecentFlows(capacity: 1)
  let evicted = flows.add(flow(1))
  flows.add(flow(2))
  flows.settle(evicted, policy: denied(.enforce), verdict: .drop)
  #expect(flows.counters.flowsDropped == 1 && flows.counters.policyDropped == 1)
  #expect(flows.records.map(\.verdict) == [.allow])
  #expect(flows.records[0].policy == nil)
}

@Test func heldFlowsAreCounted() {
  var flows = RecentFlows()
  flows.countHeld()
  flows.countHeld()
  flows.countResumedWithoutAnswer(.timeout)
  flows.countResumedWithoutAnswer(.overflow)
  flows.countResumedWithoutAnswer(.stop)
  flows.countNotHeld()
  #expect(flows.counters.flowsHeld == 2)
  #expect(flows.counters.resumedByTimeout == 1)
  #expect(flows.counters.overflowed == 2)
  #expect(flows.counters.resumedOnStop == 1)
}
