import ControlAPI
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

/// A rule definition for the example app reaching `remote`, which tests vary to get distinct
/// definitions.
func sampleDefinition(
  action: RuleAction, remote: RemoteMatch = .domain("example.com")
) -> RuleDefinition {
  RuleDefinition(
    process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me, remote: remote,
    ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: action,
    priority: .normal)
}

/// A clock a test moves by hand. Starts with a fraction of a second, so tests see what the
/// service cuts to whole seconds.
final class TestClock: Sendable {
  static let start = Date(timeIntervalSince1970: 1_790_000_000.75)
  private let current = Mutex(TestClock.start)

  var now: Date { current.withLock { $0 } }

  func advance(by seconds: TimeInterval) {
    current.withLock { $0 += seconds }
  }

  func set(_ date: Date) {
    current.withLock { $0 = date }
  }
}

/// Ids 00000000-0000-4000-8000-000000000001, …002 and so on, in the order the service asks.
final class TestIDs: Sendable {
  private let issued = Mutex(0)

  static func id(_ number: Int) -> UUID {
    UUID(uuidString: String(format: "00000000-0000-4000-8000-%012d", number))!
  }

  func next() -> UUID {
    TestIDs.id(
      issued.withLock {
        $0 += 1
        return $0
      })
  }
}

/// A service with a test clock and ids, and requests sent to it as encoded envelopes, the way a
/// client sends them.
struct ServiceUnderTest {
  /// The session of what the service does on its own.
  static let serviceSession = UUID(uuidString: "00000000-0000-4000-8000-0000000000BB")!

  let clock = TestClock()
  let ids = TestIDs()
  let service: PolicyService

  init(
    rules: [Rule] = [], builtIn: BuiltInRules = .shipped, proposals: [ProposalRecord] = [],
    mode: OperationMode = .alert, filter: FilterState = .running, agentAccess: AgentAccess = .on,
    agentNarrowAllow: AgentNarrowAllow = .off
  ) {
    let clock = clock
    let ids = ids
    service = PolicyService(
      state: PolicyState(
        rules: rules, builtIn: builtIn, proposals: proposals, filter: filter, mode: mode,
        agentAccess: agentAccess, agentNarrowAllow: agentNarrowAllow,
        extensionHealth: .healthy, productVersion: "0.1.0"),
      now: { clock.now }, newID: { ids.next() }, serviceSession: Self.serviceSession)
  }

  /// The encoded answer to `request` from `caller`, sent claiming to be `client`.
  func reply(to request: ControlRequest, as caller: Caller, claiming client: ClaimedClient? = nil)
    async throws -> Data
  {
    await service.handle(
      try JSONEncoder().encode(RequestEnvelope(request, client: client)), caller: caller)
  }

  func send(
    _ request: ControlRequest, as caller: Caller, claiming client: ClaimedClient? = nil
  ) async throws -> Result<ControlResponse, ControlError> {
    let reply = try await reply(to: request, as: caller, claiming: client)
    return try JSONDecoder().decode(ResponseEnvelope.self, from: reply).result
  }

  func send(_ request: ControlRequest, as role: CallerRole) async throws -> Result<
    ControlResponse, ControlError
  > {
    try await send(request, as: Caller(role: role, name: "\(role)-caller"))
  }

  func rules() async throws -> [Rule] {
    guard case .success(.rules(let rules)) = try await send(.listRules(RuleQuery()), as: .reader)
    else { throw ControlError.undecodableAnswer }
    return rules
  }

  func status() async throws -> FirewallStatus {
    guard case .success(.status(let status)) = try await send(.getStatus, as: .reader)
    else { throw ControlError.undecodableAnswer }
    return status
  }
}

/// The session of every caller a test makes by name, unless it names another.
let testSession = UUID(uuidString: "00000000-0000-4000-8000-0000000000AA")!

extension Caller {
  /// A caller the host verified only by kind, name and session, as most tests need.
  init(role: CallerRole, name: String, session: UUID = testSession) {
    self.init(role: role, identity: CallerIdentity(kind: .cli, name: name, session: session))
  }
}

/// Two built-in rules, as a test table: DNS-like allow of `high` priority and a second to switch
/// independently. The real table is the product's; tests never depend on it.
let testBuiltIns = BuiltInRules(
  version: 1,
  table: [
    BuiltInRule(
      id: TestIDs.id(901),
      definition: RuleDefinition(
        process: .codeID(CodeID("apple/com.example.resolver")!), owner: .anyone, remote: .any,
        ports: .only([PortRange(53)]), protocol: .udp, direction: .outgoing, action: .allow,
        priority: .high),
      notes: "Lets the system look up names."),
    BuiltInRule(
      id: TestIDs.id(902),
      definition: RuleDefinition(
        process: .codeID(CodeID("apple/com.example.clock")!), owner: .anyone, remote: .any,
        ports: .only([PortRange(123)]), protocol: .udp, direction: .outgoing, action: .allow,
        priority: .high),
      notes: "Lets the system set its clock."),
  ])
