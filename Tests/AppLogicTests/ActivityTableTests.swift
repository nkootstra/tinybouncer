import ExtensionLogic
import Foundation
import Testing
import TinyBouncerCore

@testable import AppLogic

private func record(
  _ code: String = "TEAM/com.example.app", port: UInt16? = 443, verdict: FlowVerdict = .allow,
  policy: PolicyOutcome? = nil
) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: 0), direction: .outbound, socketProtocol: 6,
    remotePort: port, hasHostname: true, verdict: verdict,
    identity: .code(codeID: code, anchor: "developerID"), policy: policy)
}

private func row(_ record: FlowRecord, id: Int = 0) -> FlowColumns { FlowColumns(record, id: id) }

private let ruleID = UUID()

@Test(arguments: [
  (nil as PolicyOutcome?, FlowVerdict.allow, VerdictBadge.Kind.allowed),
  (nil, .drop, .dropped),
  (
    PolicyOutcome(verdict: .allow, ruleID: ruleID, reason: .allowRule, stage: .shadow), .allow,
    .allowed
  ),
  (
    PolicyOutcome(verdict: .deny, ruleID: ruleID, reason: .denyRule, stage: .shadow), .allow,
    .wouldDrop
  ),
  (
    PolicyOutcome(verdict: .deny, ruleID: ruleID, reason: .denyRule, stage: .enforce, drops: true),
    .drop, .dropped
  ),
  (PolicyOutcome(verdict: .ask, reason: .ask, stage: .enforce), .allow, .alerted),
  (PolicyOutcome(verdict: .deny, reason: .modeDeny, stage: .enforce), .allow, .allowed),
])
func theBadgeFollowsTheRecord(policy: PolicyOutcome?, verdict: FlowVerdict, kind: VerdictBadge.Kind)
{
  #expect(VerdictBadge(record(verdict: verdict, policy: policy)).kind == kind)
}

@Test func eachBadgeHasItsOwnWordsAndLook() {
  let kinds = VerdictBadge.Kind.allCases
  func badge(_ kind: VerdictBadge.Kind) -> VerdictBadge {
    switch kind {
    case .allowed: VerdictBadge(record())
    case .dropped: VerdictBadge(record(verdict: .drop))
    case .alerted: VerdictBadge(record(policy: .init(verdict: .ask, reason: .ask, stage: .shadow)))
    case .wouldDrop:
      VerdictBadge(record(policy: .init(verdict: .deny, reason: .denyRule, stage: .shadow)))
    }
  }
  #expect(kinds.map { badge($0).label } == ["Allowed", "Dropped", "Alerted", "Would drop"])
  #expect(kinds.map { badge($0).look } == [.neutral, .red, .orange, .redOutline])
}

@Test(arguments: [
  ("", []),
  ("safari", [FlowFilter.Term.text("safari")]),
  ("app:Safari", [.app("Safari")]),
  ("APP:x port:443", [.app("x"), .port(443)]),
  ("verdict:WouldDrop", [.verdict(.wouldDrop)]),
  ("verdict:dropped", [.verdict(.dropped)]),
  ("verdict:nope", [.text("verdict:nope")]),
  ("port:abc", [.text("port:abc")]),
  ("port:70000", [.text("port:70000")]),
  ("host:example.com", [.text("host:example.com")]),
  ("app:", [.text("app:")]),
  ("  a   b ", [.text("a"), .text("b")]),
])
func theFilterReadsTokensAndPlainText(input: String, terms: [FlowFilter.Term]) {
  #expect(FlowFilter(parsing: input).terms == terms)
}

@Test func theFilterMatchesRows() {
  let safari = row(record("apple/com.apple.Safari", port: 443))
  let curl = row(
    record(
      "apple/com.apple.curl", port: 80,
      policy: .init(verdict: .deny, reason: .denyRule, stage: .shadow)), id: 1)
  func matching(_ text: String) -> [Int] {
    [safari, curl].filter { FlowFilter(parsing: text).matches($0) }.map(\.id)
  }
  #expect(matching("") == [0, 1])
  #expect(matching("SAFARI") == [0])
  #expect(matching("app:curl") == [1])
  #expect(matching("port:80") == [1])
  #expect(matching("tcp") == [0, 1])
  #expect(matching("verdict:wouldDrop") == [1])
  #expect(matching("verdict:allowed") == [0])
  #expect(matching("app:apple port:443") == [0])
  #expect(matching("app:safari port:80") == [])
  #expect(matching("host:safari") == [])
}

@Test func hidingAProgramHidesAllItsRowsUntilShownAgain() {
  let rows = [
    row(record("a/one"), id: 0), row(record("a/two"), id: 1), row(record("a/one"), id: 2),
  ]
  var hidden = HiddenApps()
  hidden.hide(rows[0])
  let shown = FlowFilter.visible(rows, filter: FlowFilter(parsing: ""), hidden: hidden)
  #expect(shown.map(\.id) == [1])
  hidden.showAll()
  #expect(FlowFilter.visible(rows, filter: FlowFilter(parsing: ""), hidden: hidden).count == 3)
}

@Test func theInspectorShowsEscapedFieldsAndTheRule() {
  let policy = PolicyOutcome(verdict: .deny, ruleID: ruleID, reason: .denyRule, stage: .shadow)
  let detail = FlowDetail(
    row(
      FlowRecord(
        time: Date(), direction: .inbound, socketProtocol: 17, remotePort: nil, hasHostname: false,
        verdict: .allow, identity: .code(codeID: "evil\u{1B}[2J", anchor: "x\u{7}y"),
        lookupMicroseconds: 1500, policy: policy)))
  let fields = Dictionary(uniqueKeysWithValues: detail.fields.map { ($0.label, $0.value) })
  #expect(fields["Rule"] == ruleID.uuidString)
  #expect(fields["Verdict"] == "Would drop")
  #expect(fields["Direction"] == "Inbound")
  #expect(fields["Port"] == "Unknown")
  #expect(fields["Lookup"] == "1.500ms")
  #expect(
    !detail.fields.contains {
      $0.value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    })
}

@Test func theInspectorOmitsTheRuleBeforeTheRulesWereAsked() {
  let labels = FlowDetail(row(record())).fields.map(\.label)
  #expect(!labels.contains("Rule"))
}
