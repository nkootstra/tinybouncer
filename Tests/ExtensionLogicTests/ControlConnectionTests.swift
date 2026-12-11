import ControlAPI
import ExtensionLogic
import Foundation
import Synchronization
import Testing
import TinyBouncerCore
import TinyBouncerService

private func service(agentAccess: AgentAccess = .on) -> PolicyService {
  PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .alert, agentAccess: agentAccess,
      extensionHealth: .healthy, productVersion: "1.2.3"))
}

private func connection(
  _ identifier: String, _ access: String, to service: PolicyService
) throws -> ControlConnection {
  let grant = try #require(ControlGrant(signingIdentifier: identifier, access: access))
  let caller = Caller(
    role: grant.role,
    identity: grant.identity(session: UUID(), teamID: "ABCDE12345", user: nil, pid: 1))
  return ControlConnection(caller: caller) { service }
}

private func command(to service: PolicyService) throws -> ControlConnection {
  try connection("com.tinybouncer.cli", "command", to: service)
}

/// Sends `request` through `connection` the way the XPC handler does and waits for the one reply.
private func send(_ request: ControlRequest, _ connection: ControlConnection) async throws
  -> (Result<ControlResponse, ControlError>, ServedCall)
{
  let bytes = try JSONEncoder().encode(RequestEnvelope(request))
  let (data, served) = await answer(bytes, connection)
  return (try JSONDecoder().decode(ResponseEnvelope.self, from: data).result, served)
}

private func answer(_ bytes: Data, _ connection: ControlConnection) async -> (Data, ServedCall) {
  let served = Mutex<ServedCall?>(nil)
  let data = await withCheckedContinuation { continuation in
    connection.handle(bytes, served: { call in served.withLock { $0 = call } }) {
      continuation.resume(returning: $0)
    }
  }
  return (data, served.withLock { $0 } ?? ServedCall(call: nil, result: .ok))
}

private func status(_ result: Result<ControlResponse, ControlError>) -> ChangeStatus? {
  guard case .success(.change(let outcome)) = result, case .known(let status) = outcome.status
  else { return nil }
  return status
}

private func rule(_ action: RuleAction, _ host: String) -> NewRule {
  NewRule(
    definition: RuleDefinition(
      process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
      remote: .domain(DNSName(host)), ports: .only([PortRange(443)]), protocol: .tcp,
      direction: .outgoing, action: action, priority: .normal))
}

/// Every call is served, reads and writes alike: the extension no longer answers any call
/// itself.
@Test func everyCallReachesTheService() async throws {
  let connection = try command(to: service())
  for request in [
    ControlRequest.getStatus, .getCapabilities, .listRules(RuleQuery()), .listAudit(AuditQuery()),
    .exportRules,
  ] {
    let (result, served) = try await send(request, connection)
    guard case .success = result else {
      Issue.record("\(request.call) answered \(result)")
      continue
    }
    #expect(served == ServedCall(call: request.call, result: .ok))
  }
  let (version, _) = try await send(.getVersion, connection)
  #expect(version == .success(.version(ServiceVersion(productVersion: "1.2.3"))))
}

/// What the command line, `operator`, may do (provisional): read everything, make tightening
/// changes, and file every widening one as a proposal, turning agent access on included. It may
/// not approve or reject a proposal, which needs `editor`, nor list or answer connection alerts,
/// which need `admin`: a terminal alone never proves a person.
@Test func theCommandLineIsAnOperatorThatCannotApprove() async throws {
  #expect(
    Set(ControlCall.allCases.filter { $0.minimumRole > .operator })
      == [.approveProposal, .rejectProposal, .listAlerts, .answerAlert])

  let connection = try command(to: service(agentAccess: .off))
  // Agent access off does not shut a command out: it is not the MCP server.
  #expect(status(try await send(.addRule(rule(.deny, "a.example")), connection).0) == .applied)
  #expect(status(try await send(.addRule(rule(.allow, "b.example")), connection).0) == .proposed)
  #expect(status(try await send(.setMode(.silentAllow), connection).0) == .proposed)
  #expect(status(try await send(.setMode(.silentDeny), connection).0) == .applied)
  #expect(status(try await send(.pauseFilter(minutes: 5), connection).0) == .proposed)
  let (on, _) = try await send(.setAgentAccess(.on), connection)
  #expect(status(on) == .proposed)
  guard case .success(.change(let outcome)) = on, let proposal = outcome.proposal else {
    Issue.record("not filed: \(on)")
    return
  }
  for request in [
    ControlRequest.approveProposal(id: proposal.id), .rejectProposal(id: proposal.id),
  ] {
    let (result, served) = try await send(request, connection)
    #expect(result == .failure(.notPermitted(requiredRole: .known(.editor))))
    #expect(served == ServedCall(call: request.call, result: .failure("notPermitted")))
    #expect(ServiceLog.isRefusal(served))
  }
  // Turning agent access off only takes the MCP server's calls away: made at once.
  let accessOn = try command(to: service(agentAccess: .on))
  #expect(status(try await send(.setAgentAccess(.off), accessOn).0) == .applied)
}

/// The app is `admin`: it approves what the command line proposed.
@Test func theAppApprovesWhatTheCommandLineProposed() async throws {
  let shared = service(agentAccess: .off)
  let (on, _) = try await send(.setAgentAccess(.on), try command(to: shared))
  guard case .success(.change(let outcome)) = on, let proposal = outcome.proposal else {
    Issue.record("not filed: \(on)")
    return
  }
  let app = try connection("com.tinybouncer.app", "app", to: shared)
  guard case .success(.resolution) = try await send(.approveProposal(id: proposal.id), app).0
  else {
    Issue.record("not approved")
    return
  }
  let (now, _) = try await send(.getStatus, app)
  guard case .success(.status(let firewall)) = now else { return }
  #expect(firewall.agentAccess == .known(.on))
}

/// A request over the cap is refused before anything reads it, and the service never sees it.
@Test func anOversizedRequestIsRefusedBeforeTheService() async throws {
  let connection = ControlConnection(
    caller: Caller(
      role: .operator, identity: CallerIdentity(kind: .cli, name: "tinybouncer", session: UUID()))
  ) {
    Issue.record("the service was asked")
    return service()
  }
  let (data, served) = await answer(
    Data(count: PolicyService.maximumRequestSize + 1), connection)
  let result = try JSONDecoder().decode(ResponseEnvelope.self, from: data).result
  guard case .failure(.invalidRequest) = result else {
    Issue.record("answered \(result)")
    return
  }
  #expect(served == ServedCall(call: nil, result: .failure("invalidRequest")))
}

/// A connection with `maximumInFlight` requests waiting gets `rateLimited` for the next at once,
/// without waiting on the service; the ones waiting are answered when the service is ready.
@Test func aConnectionCannotQueueUnboundedWork() async throws {
  let ready = Eventually<PolicyService>()
  let connection = ControlConnection(
    caller: Caller(
      role: .operator, identity: CallerIdentity(kind: .cli, name: "tinybouncer", session: UUID()))
  ) { await ready.value() }
  let bytes = try JSONEncoder().encode(RequestEnvelope(.getVersion))
  let answered = Mutex(0)
  await withTaskGroup(of: Void.self) { group in
    for _ in 0..<ControlConnection.maximumInFlight {
      group.addTask {
        _ = await answer(bytes, connection)
        answered.withLock { $0 += 1 }
      }
    }
    // Let every one of them reach the connection before the extra one.
    while connection.inFlightCount < ControlConnection.maximumInFlight {
      await Task.yield()
    }
    let (data, served) = await answer(bytes, connection)
    #expect(served == ServedCall(call: nil, result: .failure("rateLimited")))
    let result = try? JSONDecoder().decode(ResponseEnvelope.self, from: data).result
    guard case .failure(.rateLimited) = result else {
      Issue.record("answered \(String(describing: result))")
      return
    }
    #expect(answered.withLock { $0 } == 0)
    ready.set(service())
  }
  #expect(answered.withLock { $0 } == ControlConnection.maximumInFlight)
  #expect(connection.inFlightCount == 0)
}

/// What reaches the log names only a known call and a known code, whatever the peer sent.
@Test(
  arguments: [
    (#"{"apiVersion":1,"request":{"call":"\u001b[2Jevil"}}"#, nil as ControlCall?),
    (#"{"apiVersion":1,"request":{"call":"getStatus","x":"\u001b[2J"}}"#, .getStatus),
    ("not json", nil),
  ])
func theLogNamesOnlyKnownCalls(request: String, call: ControlCall?) async throws {
  let connection = try command(to: service())
  let (_, served) = await answer(Data(request.utf8), connection)
  #expect(served.call == call)
  guard case .failure(let code) = served.result else {
    Issue.record("answered")
    return
  }
  #expect(["unsupportedCall", "invalidRequest"].contains(code))
  #expect(!served.text.contains("\u{1B}"))
  #expect(
    ServiceLog.served(served, ControlGrant.all[1], session: UUID()).unicodeScalars.allSatisfy {
      $0.isASCII && $0.value >= 0x20
    })
}

@Test func theStartLineSaysWhetherTheServiceIsDegraded() {
  let healthy = FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: .healthy, agentAccess: .on,
    productVersion: "1")
  #expect(
    ServiceLog.started(status: healthy, rules: 3)
      == ("Service started: rules=3 mode=alert filter=running agentAccess=on", false))
  let degraded = FirewallStatus(
    filter: .running, mode: .alert, extensionHealth: .degraded, storeIssue: .unreadable,
    agentAccess: .off, productVersion: "1")
  let line = ServiceLog.started(status: degraded, rules: 0)
  #expect(line.degraded)
  #expect(
    line.text.hasPrefix("Service started DEGRADED: the policy store cannot be read (unreadable)"))
}

@Test func aValueSetLaterWakesEveryoneWaiting() async {
  let eventually = Eventually<Int>()
  async let first = eventually.value()
  async let second = eventually.value()
  eventually.set(1)
  eventually.set(2)
  #expect(await first == 1)
  #expect(await second == 1)
  #expect(await eventually.value() == 1)
}
