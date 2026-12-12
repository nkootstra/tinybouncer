import ControlAPI
import ExtensionLogic
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerCore
import TinyBouncerService

@testable import AppLogic

private let codeText = "ABCDE12345/com.example.app"

private func flow(
  identity: FlowIdentity? = nil, hostname: String? = "api.Example.com",
  address: String? = "93.184.216.34", direction: FlowDirection = .outbound,
  socketProtocol: Int32 = 6, port: UInt16? = 443,
  path: String? = "/Applications/Example.app/Contents/MacOS/example"
) -> FlowColumns {
  FlowColumns(
    FlowRecord(
      time: Date(timeIntervalSince1970: 0), direction: direction, socketProtocol: socketProtocol,
      remotePort: port, hasHostname: hostname != nil, verdict: .allow,
      identity: identity ?? .code(codeID: codeText, anchor: "developerID"),
      hostname: hostname, remoteAddress: address, executablePath: path),
    id: 1)
}

private func actions(_ row: FlowColumns) -> FlowActions { FlowActions(row) }

@Test func aFullRowOffersEveryAction() {
  let items = actions(flow()).items
  #expect(
    items.map(\.title) == [
      "Block Example", "Block api.Example.com for Example", "Allow api.Example.com for Example…",
      "Copy Destination", "Copy Row",
    ])
  #expect(items.allSatisfy { $0.isEnabled })
}

@Test(arguments: [
  (FlowIdentity.code(codeID: nil, anchor: "x"), "code identity"),
  (.issue("unsigned"), "code identity"),
  (.pending, "code identity"),
])
func aRowWithoutACodeIDOffersNoRuleAndSaysWhy(identity: FlowIdentity, reason: String) {
  let offered = actions(flow(identity: identity))
  for action in [FlowActions.Action.blockApp, .blockHost, .allowHost] {
    #expect(offered.item(action)?.disabledReason?.contains(reason) == true)
  }
  #expect(offered.blockApp() == nil && offered.blockHost() == nil && offered.allowDraft() == nil)
  #expect(offered.item(.copyRow)?.isEnabled == true)
}

@Test func onlyAnOutgoingConnectionCanBeBlockedOrAllowed() {
  for direction in [FlowDirection.inbound, .unknown] {
    let offered = actions(flow(direction: direction))
    #expect(offered.item(.blockApp)?.disabledReason?.contains("outgoing") == true)
    #expect(offered.blockApp() == nil)
  }
}

@Test func aRowWithoutADestinationBlocksTheAppAndNothingElse() {
  let offered = actions(flow(hostname: nil, address: nil))
  #expect(offered.item(.blockApp)?.isEnabled == true)
  #expect(offered.item(.blockHost)?.disabledReason != nil)
  #expect(offered.item(.allowHost)?.disabledReason != nil)
  #expect(offered.item(.copyDestination)?.disabledReason != nil)
  #expect(offered.blockHost() == nil && offered.allowDraft() == nil)
}

@Test func allowingNeedsAProtocolTheRulesCanDescribe() {
  let offered = actions(flow(socketProtocol: 132))
  #expect(offered.item(.blockHost)?.isEnabled == true)
  #expect(offered.item(.allowHost)?.disabledReason?.contains("protocol") == true)
}

@Test func blockingTheAppMakesOneDenyRuleForEveryDestination() throws {
  let change = try #require(actions(flow()).blockApp())
  #expect(
    change.rule
      == NewRule(
        definition: RuleDefinition(
          process: .codeID(try #require(CodeID(codeText))), owner: .anyone, remote: .any,
          ports: .any, protocol: .any, direction: .outgoing, action: .deny, priority: .normal)))
  #expect(change.presenceReason == nil)
  #expect(change.done == "Example is blocked from every destination.")
}

@Test func blockingAHostNamesTheHostnameElseTheAddress() throws {
  let code = try #require(CodeID(codeText))
  let named = try #require(actions(flow()).blockHost())
  #expect(
    named.rule.definition
      == RuleDefinition(
        process: .codeID(code), owner: .anyone, remote: .host(DNSName("api.example.com")),
        ports: .any, protocol: .any, direction: .outgoing, action: .deny, priority: .normal))
  let bare = try #require(actions(flow(hostname: nil, address: "fe80::1%en0")).blockHost())
  #expect(bare.rule.definition.remote == .ip(try #require(IPRange("fe80::1"))))
  #expect(bare.done == "Example is blocked from reaching fe80::1.")
}

@Test func textFromTheProgramIsEscapedWherever() throws {
  let row = flow(
    hostname: "evil\u{1B}[31m.example.com", path: "/Applications/Bad\u{202E}App.app/x")
  let offered = actions(row)
  for text in offered.items.map(\.title) + [offered.blockHost()?.done ?? ""] {
    #expect(!text.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x202E })
  }
  var draft = try #require(offered.allowDraft())
  draft.set(server: .thisHost)
  #expect(!draft.sentence.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x202E })
  #expect(!FlowCopy.text([row]).unicodeScalars.contains { $0.value == 0x1B })
}

@Test func theAllowSheetStartsNarrowAndLastsForEver() throws {
  let draft = try #require(actions(flow()).allowDraft())
  #expect(draft.servers == [.thisHost, .wholeDomain, .anyServer])
  #expect(draft.ports == [.thisPort, .anyPort])
  #expect(draft.durations == [.hours(1), .untilQuit, .always])
  #expect(draft.sentence == "Example may reach api.Example.com:443 for ever")
  #expect(!draft.needsPresence)
}

@Test func theSentenceFollowsTheChoices() throws {
  var draft = try #require(actions(flow()).allowDraft())
  draft.set(server: .wholeDomain)
  draft.set(duration: .untilQuit)
  #expect(
    draft.sentence == "Example may reach example.com and its subdomains on port 443 until it quits")
  draft.set(port: .anyPort)
  draft.set(duration: .always)
  #expect(draft.sentence == "Example may reach example.com and its subdomains on any port for ever")
  draft.set(server: .anyServer)
  #expect(draft.sentence == "Example may reach any server on any port for ever")
  draft.set(duration: .once)  // makes no rule, so it is not offered
  #expect(draft.selection.choice.duration == .always)
}

@Test func anIPv6HostIsBracketedBeforeItsPort() throws {
  let draft = try #require(actions(flow(hostname: nil, address: "2001:db8::1")).allowDraft())
  #expect(draft.sentence == "Example may reach [2001:db8::1]:443 for ever")
}

@Test(arguments: [
  (AlertServer.thisHost, AlertPort.thisPort, AlertDuration.always, false),
  (.thisHost, .thisPort, .untilQuit, false),
  (.thisHost, .thisPort, .hours(1), false),
  (.wholeDomain, .thisPort, .hours(1), true),
  (.anyServer, .thisPort, .hours(1), true),
  (.thisHost, .anyPort, .hours(1), true),
])
func theOwnerMustBePresentForABroadOrLastingAllow(
  server: AlertServer, port: AlertPort, duration: AlertDuration, needs: Bool
) throws {
  var draft = try #require(actions(flow()).allowDraft())
  draft.set(server: server)
  draft.set(port: port)
  draft.set(duration: duration)
  #expect(draft.needsPresence == needs)
  let change = try #require(draft.change(at: Date(timeIntervalSince1970: 1000)))
  #expect((change.presenceReason != nil) == needs)
  #expect(change.presenceReason?.contains(draft.sentence) ?? true)
}

@Test func theAllowRuleHasTheChosenFieldsAndEnd() throws {
  var draft = try #require(actions(flow()).allowDraft())
  let now = Date(timeIntervalSince1970: 1000)
  let change = try #require(draft.change(at: now))
  #expect(
    change.rule.definition
      == RuleDefinition(
        process: .codeID(try #require(CodeID(codeText))), owner: .me,
        remote: .host(DNSName("api.example.com")), ports: .only([PortRange(443)]),
        protocol: .tcp, direction: .outgoing, action: .allow, priority: .normal))
  #expect(change.rule.lifetime == .forever)
  draft.set(duration: .hours(1))
  #expect(draft.change(at: now)?.rule.lifetime == .until(now.addingTimeInterval(3600)))
  draft.set(duration: .untilQuit)
  #expect(draft.change(at: now)?.rule.lifetime == .untilQuit)
}

@Test func copyingGivesWhatTheTableShows() {
  let rows = [flow(), flow(hostname: nil, address: nil)]
  #expect(FlowCopy.destinations(rows) == "api.Example.com")
  let lines = FlowCopy.text(rows).split(separator: "\n").map { $0.split(separator: "\t") }
  #expect(lines.count == 2)
  #expect(
    lines[0].map(String.init).dropFirst().prefix(3) == [
      "Example", "api.Example.com", "TCP out, port 443",
    ])
  #expect(lines[1][2] == "Not given")
}

// MARK: Making and undoing

private let person = Caller(
  role: .admin, identity: CallerIdentity(kind: .app, name: "app", session: UUID()))

private func service() -> PolicyService {
  PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: "0.1.0"))
}

private func session(_ service: PolicyService) -> ControlSession {
  ControlSession { _ in
    ControlClient(transport: InProcessTransport(service: service, caller: person))
  }
}

private func saved(_ session: ControlSession) async throws -> [Rule] {
  try await session.call { try await $0.rules() }.get()
}

@Test func aBlockIsAppliedAtOnceAndUndone() async throws {
  let session = session(service())
  let change = try #require(actions(flow()).blockApp())
  let made = await session.make(change) { _ in
    Issue.record("a block asks nobody")
    return false
  }
  #expect(made.succeeded && made.message == change.done)
  let undo = try #require(made.undo)
  #expect(try await saved(session).map(\.id) == [undo.id])
  let undone = await session.undo(undo)
  #expect(undone.succeeded && undone.undo == nil)
  #expect(try await saved(session).isEmpty)
  // The rule is gone: undoing again says so, in words.
  let again = await session.undo(undo)
  #expect(!again.succeeded && again.message.hasPrefix("Not undone."))
}

@Test func aBroadAllowWaitsForTheOwnerAndSendsNothingWithoutIt() async throws {
  let session = session(service())
  var draft = try #require(actions(flow()).allowDraft())
  draft.set(server: .wholeDomain)
  let change = try #require(draft.change(at: Date()))
  let refused = await session.make(change) { _ in false }
  #expect(!refused.succeeded && refused.message.hasPrefix("Not made: the system did not confirm"))
  #expect(try await saved(session).isEmpty)
  let reason = Locked<String?>(nil)
  let made = await session.make(change) { text in
    reason.set(text)
    return true
  }
  #expect(made.succeeded && made.message == draft.sentence + ".")
  #expect(reason.value == change.presenceReason)
  #expect(try await saved(session).count == 1)
}

@Test func aRuleTheExtensionRefusesIsSaidInWords() async throws {
  let session = session(service())
  let change = try #require(actions(flow()).blockApp())
  _ = await session.make(change) { _ in true }
  let twice = await session.make(change) { _ in true }
  #expect(!twice.succeeded && twice.undo == nil)
  #expect(twice.message == "Not made. A rule like that exists already.")
  let offline = ControlSession { _ in nil }
  let none = await offline.make(change) { _ in true }
  #expect(!none.succeeded && none.message.hasPrefix("Not made."))
}

private final class Locked<Value: Sendable>: @unchecked Sendable {
  private let lock = NSLock()
  private var stored: Value
  init(_ value: Value) { stored = value }
  var value: Value { lock.withLock { stored } }
  func set(_ value: Value) { lock.withLock { stored = value } }
}
