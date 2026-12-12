import ExtensionLogic
import Foundation
import Testing

@Test func snapshotRoundTrips() throws {
  var flows = RecentFlows(capacity: 4)
  flows.complete(flows.add(flow(1)), identity: resolvedApp, lookupMicroseconds: 1200)
  flows.add(flow(3, policy: .allowed(.filterPaused, stage: .shadow)))
  flows.add(flow(2, verdict: .drop, hasHostname: false, identity: .issue("lookupFailed(1)")))
  let snapshot = flows.snapshot
  #expect(snapshot.version == FlowSnapshot.currentVersion)
  #expect(try FlowSnapshot.decoded(from: snapshot.encoded()) == snapshot)
}

@Test func snapshotOfAnotherVersionIsRefused() throws {
  var snapshot = RecentFlows().snapshot
  snapshot.version = FlowSnapshot.currentVersion + 1
  #expect(throws: FlowSnapshotError.otherVersion(FlowSnapshot.currentVersion + 1)) {
    try FlowSnapshot.decoded(from: snapshot.encoded())
  }
}

@Test(arguments: ["", "{}", "[]", #"{"version":2}"#, #"{"version":2,"records":5}"#])
func unreadableSnapshotIsRefused(json: String) {
  #expect(throws: FlowSnapshotError.unreadable) {
    try FlowSnapshot.decoded(from: Data(json.utf8))
  }
}

@Test func oversizedSnapshotIsRefusedUnread() {
  let data = Data(repeating: 0x20, count: FlowSnapshot.maximumEncodedSize + 1)
  #expect(throws: FlowSnapshotError.tooLarge(data.count)) {
    try FlowSnapshot.decoded(from: data)
  }
}

@Test func snapshotWithTooManyRecordsIsRefused() throws {
  let records = Array(repeating: flow(1), count: FlowSnapshot.maximumRecords + 1)
  let snapshot = FlowSnapshot(records: records, counters: FlowCounters())
  #expect(throws: FlowSnapshotError.unreadable) {
    try FlowSnapshot.decoded(from: snapshot.encoded())
  }
}

private let flowLines: [(FlowRecord, String)] = [
  (
    flow(1, identity: resolvedApp, lookupMicroseconds: 2310),
    "verdict=allow proto=tcp dir=out port=443 hostname=yes code=ABCDE12345/com.example.app"
      + " anchor=developerID lookup=2.310ms"
  ),
  (
    flow(1, verdict: .drop, identity: resolvedApp),
    "verdict=drop proto=tcp dir=out port=443 hostname=yes code=ABCDE12345/com.example.app"
      + " anchor=developerID lookup=cached"
  ),
  (
    flow(1, hasHostname: false, identity: .issue("lookupFailed(100001)"), lookupMicroseconds: 40),
    "verdict=allow proto=tcp dir=out port=443 hostname=no identity=lookupFailed(100001)"
      + " lookup=0.040ms"
  ),
  (flow(1), "verdict=allow proto=tcp dir=out port=443 hostname=yes identity=pending"),
  (
    flow(1, identity: .skipped),
    "verdict=allow proto=tcp dir=out port=443 hostname=yes identity=skipped"
  ),
  (
    flow(1, identity: .code(codeID: nil, anchor: "unsigned"), lookupMicroseconds: 1_234_567),
    "verdict=allow proto=tcp dir=out port=443 hostname=yes code=none anchor=unsigned"
      + " lookup=1234.567ms"
  ),
]

@Test(arguments: flowLines)
func flowLine(record: FlowRecord, line: String) {
  #expect(FlowLine.text(record) == line)
}

/// What the rules decided ends the line, apart from the record's own fields; nothing before they
/// were asked.
@Test func policyLine() {
  let denied = flow(
    1, verdict: .drop, identity: resolvedApp,
    policy: PolicyOutcome(
      verdict: .deny, ruleID: UUID(uuidString: "00000000-0000-4000-8000-000000000009")!,
      reason: .denyRule, stage: .enforce, drops: true))
  #expect(
    FlowLine.policy(denied)
      == "policy=deny rule=00000000-0000-4000-8000-000000000009 reason=denyRule stage=enforce")
  #expect(FlowLine.text(denied).hasSuffix("lookup=cached"))
  #expect(
    FlowLine.policy(flow(1, policy: .allowed(.noPolicy, stage: .shadow)))
      == "policy=none rule=none reason=noPolicy stage=shadow")
  #expect(FlowLine.policy(flow(1)) == nil)
}

@Test func flowLineShowsOtherFieldsPlainly() {
  var record = flow(1)
  record.socketProtocol = 17
  record.direction = .inbound
  record.remotePort = nil
  record.onBehalfOfApp = true
  #expect(
    FlowLine.text(record)
      == "verdict=allow proto=udp dir=in port=none hostname=yes identity=pending onBehalf=yes")
  record.socketProtocol = 1
  record.direction = .unknown
  #expect(FlowLine.text(record).hasPrefix("verdict=allow proto=1 dir=any "))
}

/// A signing id is whatever the code's builder chose; it must not move the cursor or start a line.
@Test func flowLineEscapesIdentifiers() {
  let hostile = flow(
    1, identity: .code(codeID: "ABCDE12345/x\u{1B}[2J\nfake", anchor: "adHoc\u{202E}"),
    lookupMicroseconds: 1)
  let line = FlowLine.text(hostile)
  #expect(!line.unicodeScalars.contains { $0.value < 0x20 || $0 == "\u{202E}" })
  #expect(line.contains(#"code=ABCDE12345/x\u{1B}[2J\u{A}fake anchor=adHoc\u{202E}"#))
}

@Test func countersAsLines() {
  var counters = FlowCounters()
  counters.flowsSeen = 10
  counters.flowsDropped = 1
  counters.hostnameMissing = 4
  counters.cacheHits = 6
  counters.lookups = 3
  counters.lookupMicrosecondsTotal = 3000
  counters.lookupMicrosecondsMax = 2500
  counters.policyWouldDrop = 2
  counters.policyDropped = 1
  counters.flowsHeld = 5
  counters.resumedByTimeout = 1
  counters.overflowed = 3
  counters.resumedOnStop = 4
  counters.failures = ["gone": 1, "lookupFailed(100001)": 2, "bad\nkey": 1]
  #expect(
    FlowLine.counters(counters) == [
      "flows=10 dropped=1 hostnameMissing=4",
      "lookups=3 cached=6 skipped=0 average=1.000ms longest=2.500ms",
      "wouldDrop=2 ruleDropped=1 held=5 timedOut=1 overflow=3 stopped=4",
      #"failures: lookupFailed(100001)=2 bad\u{A}key=1 gone=1"#,
    ])
  #expect(
    FlowLine.counters(FlowCounters()) == [
      "flows=0 dropped=0 hostnameMissing=0", "lookups=0 cached=0 skipped=0",
      "wouldDrop=0 ruleDropped=0 held=0 timedOut=0 overflow=0 stopped=0",
    ])
}

@Test func snapshotCarriesWhenCountingBeganAndOldOnesLackIt() throws {
  let began = Date(timeIntervalSince1970: 1_800_000_000)
  let snapshot = RecentFlows(since: began).snapshot
  #expect(try FlowSnapshot.decoded(from: snapshot.encoded()).counters.countingSince == began)

  // An extension from before the field: the same snapshot without the key still reads, with no start.
  let old = try JSONSerialization.jsonObject(with: RecentFlows().snapshot.encoded())
  let json = try JSONSerialization.data(withJSONObject: old)
  #expect(try FlowSnapshot.decoded(from: json).counters.countingSince == nil)
}

/// A counter at its limit stays there rather than trapping the filter.
@Test func countersSaturateInsteadOfTrapping() {
  var full = FlowCounters()
  full.flowsSeen = .max
  full.flowsDropped = .max
  full.cacheHits = .max
  full.lookupMicrosecondsTotal = .max
  var flows = RecentFlows(counters: full)
  flows.add(flow(1, verdict: .drop))
  flows.add(flow(2))
  flows.complete(flows.add(flow(3)), identity: resolvedApp, lookupMicroseconds: 5)
  #expect(flows.counters.flowsSeen == .max)
  #expect(flows.counters.flowsDropped == .max)
  #expect(flows.counters.cacheHits == .max)
  #expect(flows.counters.lookupMicrosecondsTotal == .max)
}

private func destinationFlow() -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: 1), direction: .outbound, socketProtocol: 6,
    remotePort: 443, hasHostname: true, verdict: .allow, identity: .pending,
    hostname: "example.com", remoteAddress: "93.184.216.34",
    executablePath: "/Applications/Example.app/Contents/MacOS/Example")
}

@Test func recordsKeepTheHostnameAddressAndPathThroughTheSnapshot() throws {
  var flows = RecentFlows()
  flows.add(destinationFlow())
  let record = try #require(try FlowSnapshot.decoded(from: flows.snapshot.encoded()).records.first)
  #expect(record.hostname == "example.com")
  #expect(record.remoteAddress == "93.184.216.34")
  #expect(record.executablePath == "/Applications/Example.app/Contents/MacOS/Example")
}

/// An extension from before the keys sends records without them, and an app from before them
/// reads a newer record's extra keys as nothing.
@Test func theDestinationKeysAreOptionalOnTheWire() throws {
  var flows = RecentFlows()
  flows.add(destinationFlow())
  var object = try #require(
    try JSONSerialization.jsonObject(with: flows.snapshot.encoded()) as? [String: Any])
  var records = try #require(object["records"] as? [[String: Any]])
  for key in ["hostname", "remoteAddress", "executablePath"] {
    #expect(records[0][key] != nil)
    records[0][key] = nil
  }
  object["records"] = records
  let old = try JSONSerialization.data(withJSONObject: object)
  let record = try #require(try FlowSnapshot.decoded(from: old).records.first)
  #expect(record.hostname == nil && record.remoteAddress == nil && record.executablePath == nil)
  #expect(record.hasHostname)

  records[0]["somethingNewer"] = "x"
  object["records"] = records
  let newer = try JSONSerialization.data(withJSONObject: object)
  #expect(try FlowSnapshot.decoded(from: newer).records.count == 1)
}

@Test func theDestinationStringsAreCutAtRecordTime() {
  let long = String(repeating: "a", count: 5000)
  let record = FlowRecord(
    time: Date(), direction: .outbound, socketProtocol: 6, remotePort: 443, hasHostname: true,
    verdict: .allow, identity: .pending, hostname: long, remoteAddress: long, executablePath: long)
  #expect(record.hostname?.unicodeScalars.count == FlowRecord.hostnameLimit)
  #expect(record.remoteAddress?.unicodeScalars.count == FlowRecord.addressLimit)
  #expect(record.executablePath?.unicodeScalars.count == FlowRecord.pathLimit)
  #expect(
    FlowRecord(
      time: Date(), direction: .outbound, socketProtocol: 6, remotePort: nil, hasHostname: false,
      verdict: .allow, identity: .pending, hostname: "", remoteAddress: "", executablePath: ""
    ).hostname == nil)
}

@Test func aLookupAddsThePathOnlyWhenTheRecordHasNone() {
  var flows = RecentFlows()
  let first = flows.add(flow(1))
  flows.complete(first, identity: resolvedApp, lookupMicroseconds: 5, executablePath: "/bin/x")
  #expect(flows.records[0].executablePath == "/bin/x")
  var withPath = flow(2)
  withPath.executablePath = "/bin/kept"
  let second = flows.add(withPath)
  flows.complete(second, identity: resolvedApp, lookupMicroseconds: 5, executablePath: "/bin/y")
  #expect(flows.records[0].executablePath == "/bin/kept")
}

/// The longest strings, every character escaped to six bytes by the encoder, still fit a snapshot.
@Test func aFullSnapshotOfTheLongestStringsStaysUnderTheSizeLimit() throws {
  let escaped = String(repeating: "\u{1}", count: 1024)
  var flows = RecentFlows()
  for second in 0..<flows.capacity {
    flows.add(
      FlowRecord(
        time: Date(timeIntervalSince1970: TimeInterval(second)), direction: .outbound,
        socketProtocol: 6, remotePort: 443, hasHostname: true, verdict: .allow,
        identity: .pending, hostname: String(escaped.prefix(253)),
        remoteAddress: String(escaped.prefix(64)), executablePath: escaped))
  }
  let data = try flows.snapshot.encoded()
  #expect(data.count < FlowSnapshot.maximumEncodedSize)
  #expect(try FlowSnapshot.decoded(from: data).records.count == flows.capacity)
}

/// The log line is public: it never carries the hostname, address or path.
@Test func theFlowLineLeavesOutTheDestination() {
  let line = FlowLine.text(destinationFlow())
  #expect(!line.contains("example.com") && !line.contains("93.184") && !line.contains("Example"))
}
