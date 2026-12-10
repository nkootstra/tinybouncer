import ExtensionLogic
import Foundation
import Testing

@Test func snapshotRoundTrips() throws {
  var flows = RecentFlows(capacity: 4)
  flows.complete(flows.add(flow(1)), identity: resolvedApp, lookupMicroseconds: 1200)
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

@Test(arguments: ["", "{}", "[]", #"{"version":1}"#, #"{"version":1,"records":5}"#])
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
  counters.failures = ["gone": 1, "lookupFailed(100001)": 2, "bad\nkey": 1]
  #expect(
    FlowLine.counters(counters) == [
      "flows=10 dropped=1 hostnameMissing=4",
      "lookups=3 cached=6 skipped=0 average=1.000ms longest=2.500ms",
      #"failures: lookupFailed(100001)=2 bad\u{A}key=1 gone=1"#,
    ])
  #expect(
    FlowLine.counters(FlowCounters()) == [
      "flows=0 dropped=0 hostnameMissing=0", "lookups=0 cached=0 skipped=0",
    ])
}
