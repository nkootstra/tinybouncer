import ControlAPI
import ExtensionLogic
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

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

@Test(
  arguments: [
    ("", []),
    ("safari", [FlowFilter.Term.text("safari")]),
    ("app:Safari", [.app("Safari")]),
    ("APP:x port:443", [.app("x"), .port(443)]),
    ("verdict:WouldDrop", [.verdict(.wouldDrop)]),
    ("verdict:dropped", [.verdict(.dropped)]),
    ("verdict:nope", [.text("verdict:nope")]),
    ("port:abc", [.text("port:abc")]),
    ("port:70000", [.text("port:70000")]),
    ("host:Example.com", [.host("Example.com")]),
    ("host:", [.text("host:")]),
    ("app:", [.text("app:")]),
    ("  a   b ", [.text("a"), .text("b")]),
  ] as [(String, [FlowFilter.Term])])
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

private func destinationRecord(
  hostname: String? = "api.Example.com", address: String? = "93.184.216.34",
  path: String? = "/Applications/Example.app/Contents/MacOS/Example",
  identity: FlowIdentity = .code(codeID: "ABCDE12345/com.example.app", anchor: "developerID")
) -> FlowRecord {
  FlowRecord(
    time: Date(timeIntervalSince1970: 0), direction: .outbound, socketProtocol: 6,
    remotePort: 443, hasHostname: hostname != nil, verdict: .allow, identity: identity,
    hostname: hostname, remoteAddress: address, executablePath: path)
}

@Test func theDestinationIsTheHostnameElseTheAddressElseWhetherOneWasGiven() {
  #expect(row(destinationRecord()).destination == "api.Example.com")
  #expect(row(destinationRecord(hostname: nil)).destination == "93.184.216.34")
  #expect(row(destinationRecord(hostname: nil, address: nil)).destination == "Not given")
  // A record from an extension that kept no hostname still says one was given.
  var older = destinationRecord(hostname: nil, address: nil)
  older.hasHostname = true
  #expect(row(older).destination == "Given")
}

@Test func theHostTokenMatchesTheHostnameOrTheAddressAnywhereInIt() {
  let named = row(destinationRecord())
  let bare = row(destinationRecord(hostname: nil), id: 1)
  func matching(_ text: String) -> [Int] {
    [named, bare].filter { FlowFilter(parsing: text).matches($0) }.map(\.id)
  }
  #expect(matching("host:example.COM") == [0])
  #expect(matching("host:93.184") == [0, 1])
  #expect(matching("host:nowhere") == [])
  // Plain text reads the destination too; `app:` does not.
  #expect(matching("example.com") == [0])
  #expect(matching("216.34") == [0, 1])
  #expect(matching("app:example.com") == [])
  #expect(matching("host:example app:example") == [0])
}

@Test func theAppIsNamedFromItsBundleElseItsFileElseItsProgram() {
  let bundled = row(destinationRecord())
  #expect(bundled.appName == "Example")
  #expect(bundled.iconPath == "/Applications/Example.app")
  let nested = row(
    destinationRecord(path: "/Applications/Big.app/Contents/Helpers/Small.app/Contents/MacOS/s"))
  #expect(nested.appName == "Big")
  #expect(nested.iconPath == "/Applications/Big.app")
  let tool = row(destinationRecord(path: "/usr/bin/curl"))
  #expect(tool.appName == "curl")
  #expect(tool.iconPath == "/usr/bin/curl")
  let none = row(destinationRecord(path: nil))
  #expect(none.appName == "ABCDE12345/com.example.app")
  #expect(none.iconPath == nil)
  #expect(row(destinationRecord(path: "relative/App.app/x")).iconPath == nil)
  #expect(FlowFilter(parsing: "app:example").matches(bundled))
}

@Test func theHostnameAddressAndPathAreEscapedEverywhereTheyAreShown() {
  let evil = destinationRecord(
    hostname: "a\u{1B}[2Jb.com", address: "1\u{7}.2", path: "/x/Ev\u{1B}il.app/y")
  let shown = row(evil)
  let detail = FlowDetail(shown)
  let fields = Dictionary(uniqueKeysWithValues: detail.fields.map { ($0.label, $0.value) })
  #expect(fields["Hostname"] == "a\\u{1B}[2Jb.com")
  #expect(fields["Address"] == "1\\u{7}.2")
  #expect(fields["Program path"] == "/x/Ev\\u{1B}il.app/y")
  #expect(fields["App"] == "Ev\\u{1B}il")
  let texts = detail.fields.map(\.value) + [shown.destination, shown.appName] + shown.host
  #expect(
    !texts.contains { $0.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F } })
}

@Test func theInspectorShowsHostnameAddressAndPathAndSaysWhenNotKnown() {
  func fields(_ record: FlowRecord) -> [String: String] {
    Dictionary(uniqueKeysWithValues: FlowDetail(row(record)).fields.map { ($0.label, $0.value) })
  }
  let full = fields(destinationRecord())
  #expect(full["Hostname"] == "api.Example.com")
  #expect(full["Address"] == "93.184.216.34")
  #expect(full["Program path"] == "/Applications/Example.app/Contents/MacOS/Example")
  let bare = fields(destinationRecord(hostname: nil, address: nil, path: nil))
  #expect(bare["Hostname"] == "Not given")
  #expect(bare["Address"] == "Not known")
  #expect(bare["Program path"] == "Not known")
}

@Test func aRecordIsDescribedToTheRulesOnlyWhenItSaysEnough() throws {
  let described = try FlowExplain.connection(for: destinationRecord()).get()
  #expect(described.hostname == "api.Example.com")
  #expect(described.address == InternetAddress("93.184.216.34"))
  #expect(described.port == 443)
  #expect(described.codeID == CodeID("ABCDE12345/com.example.app"))
  #expect(described.path == nil)  // a code ID names the program
  #expect(described.protocol == .tcp && described.direction == .outgoing)

  let unsigned = try FlowExplain.connection(
    for: destinationRecord(identity: .issue("unsigned"))
  ).get()
  #expect(unsigned.codeID == nil)
  #expect(unsigned.path == "/Applications/Example.app/Contents/MacOS/Example")

  let zoned = try FlowExplain.connection(
    for: destinationRecord(hostname: nil, address: "fe80::1%en0")
  ).get()
  #expect(zoned.address == InternetAddress("fe80::1"))

  var inbound = destinationRecord()
  inbound.direction = .inbound
  #expect(throws: FlowExplain.Missing.incoming) { try FlowExplain.connection(for: inbound).get() }
  #expect(throws: FlowExplain.Missing.noDestination) {
    try FlowExplain.connection(for: destinationRecord(hostname: nil, address: nil)).get()
  }
  var odd = destinationRecord()
  odd.socketProtocol = 99
  #expect(throws: FlowExplain.Missing.protocolUnknown) {
    try FlowExplain.connection(for: odd).get()
  }
  var portless = destinationRecord()
  portless.remotePort = nil
  #expect(throws: FlowExplain.Missing.noPort) { try FlowExplain.connection(for: portless).get() }
}

private func service(rules: [Rule] = [], mode: OperationMode = .alert) -> PolicyService {
  PolicyService(
    state: PolicyState(
      rules: rules, filter: .running, mode: mode, extensionHealth: .healthy,
      productVersion: "0.1.0"))
}

private func session(over service: PolicyService) -> ControlSession {
  let caller = Caller(
    role: .admin, identity: CallerIdentity(kind: .app, name: "app", session: UUID()))
  return ControlSession { _ in
    ControlClient(transport: InProcessTransport(service: service, caller: caller))
  }
}

@Test func explainingAsksTheServiceAndSaysWhyInPlainWords() async {
  let outcome = await session(over: service(mode: .silentDeny)).explain(destinationRecord())
  #expect(outcome.succeeded)
  #expect(
    outcome.lines == [
      "Would be denied now.", "No rule covers it, so the mode decides: deny without asking.",
    ])
}

@Test func explainingAnUnreadableRecordSendsNothing() async {
  var inbound = destinationRecord()
  inbound.direction = .inbound
  let outcome = await session(over: service()).explain(inbound)
  #expect(!outcome.succeeded)
  #expect(outcome.lines.first?.hasPrefix("Not explained. ") == true)
}

@Test func explainingWithoutAConnectionSaysSo() async {
  let outcome = await ControlSession { _ in nil }.explain(destinationRecord())
  #expect(!outcome.succeeded)
  #expect(outcome.lines.first?.hasPrefix("Not explained. ") == true)
}
