#if os(macOS)
  import ControlAPI
  import Foundation
  import Security
  import Synchronization
  import Testing
  import TinyBouncerClient
  import TinyBouncerCore
  import TinyBouncerService

  // The transport against anonymous listeners in this process only: nothing here reaches a Mach
  // service, so no test ever talks to an extension running on the machine.

  /// An anonymous listener standing in for one Control API endpoint of the extension: each
  /// connection is a session of its own, answered by `service` as that session's caller, the way
  /// the extension answers each connection as the caller it decided for it.
  private final class Endpoint: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    let accepted = Mutex(0)
    let handled = Mutex(0)
    private let service: PolicyService?
    /// Every connection it accepted, so `end()` can end them as a replaced extension's do.
    private let connections = Mutex<[Accepted]>([])
    /// Unchecked: NSXPCConnection may be used from any thread.
    private struct Accepted: @unchecked Sendable { let connection: NSXPCConnection }

    /// - Parameters:
    ///   - service: Answers every request; nil never answers.
    ///   - requirement: What a peer must meet; the test runner meets none of ours.
    init(service: PolicyService?, requirement: String? = nil) {
      self.service = service
      super.init()
      if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }
      listener.delegate = self
      listener.resume()
    }

    deinit { listener.invalidate() }

    /// Ends the listener and every connection it accepted, the way they end when the extension
    /// that serves them is replaced. Ending only the listener leaves accepted connections working.
    func end() {
      listener.invalidate()
      for accepted in connections.withLock({ $0 }) { accepted.connection.invalidate() }
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
      -> Bool
    {
      let session = accepted.withLock {
        $0 += 1
        return $0
      }
      connection.exportedInterface = NSXPCInterface(with: ControlXPCService.self)
      connection.exportedObject = Exporter(
        endpoint: self,
        caller: Caller(
          role: .agent,
          identity: CallerIdentity(
            kind: .mcp, name: "tinybouncer-mcp",
            session: UUID(uuidString: String(format: "00000000-0000-4000-8000-%012d", session))!)))
      connections.withLock { $0.append(Accepted(connection: connection)) }
      connection.resume()
      return true
    }

    func connect() -> KeptXPCTransport.Connect {
      let endpoint = listener.endpoint
      return { done in
        let connection = NSXPCConnection(listenerEndpoint: endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: ControlXPCService.self)
        done(.success(connection))
      }
    }

    fileprivate func handle(
      _ request: Data, caller: Caller, reply: @escaping @Sendable (Data) -> Void
    ) {
      handled.withLock { $0 += 1 }
      guard let service else { return }
      Task { reply(await service.handle(request, caller: caller)) }
    }
  }

  /// An anonymous listener standing in for the extension's door: it hands out `endpoint`'s
  /// listener for the identifier and access in `serves`, nothing for anything else, and records
  /// what it was asked.
  private final class DoorListener: NSObject, NSXPCListenerDelegate, ExtensionDoorService,
    @unchecked Sendable
  {
    let listener = NSXPCListener.anonymous()
    let asked = Mutex<[[String]]>([])
    private let endpoint: Endpoint
    private let serves: [String]

    init(endpoint: Endpoint, serves: [String] = ["com.tinybouncer.mcp", "mcp"]) {
      self.endpoint = endpoint
      self.serves = serves
      super.init()
      listener.delegate = self
      listener.resume()
    }

    deinit { listener.invalidate() }

    func connection() -> NSXPCConnection {
      NSXPCConnection(listenerEndpoint: listener.endpoint)
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
      -> Bool
    {
      connection.exportedInterface = NSXPCInterface(with: ExtensionDoorService.self)
      connection.exportedObject = self
      connection.resume()
      return true
    }

    func endpoint(
      forIdentifier signingIdentifier: String,
      reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void
    ) {
      reply(nil)
    }

    func controlEndpoint(
      forIdentifier signingIdentifier: String, access: String,
      reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void
    ) {
      asked.withLock { $0.append([signingIdentifier, access]) }
      reply([signingIdentifier, access] == serves ? endpoint.listener.endpoint : nil)
    }
  }

  /// The designated requirement of this process, which it meets as the peer of its own anonymous
  /// listeners.
  private func ownRequirement() throws -> String {
    var code: SecCode?
    var staticCode: SecStaticCode?
    var requirement: SecRequirement?
    var text: CFString?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
      SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
      SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess,
      let requirement,
      SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text
    else { throw ControlError.unavailable }
    return text as String
  }

  private final class Exporter: NSObject, ControlXPCService, @unchecked Sendable {
    let endpoint: Endpoint
    let caller: Caller

    init(endpoint: Endpoint, caller: Caller) {
      self.endpoint = endpoint
      self.caller = caller
    }

    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
      endpoint.handle(request, caller: caller, reply: reply)
    }
  }

  private func service() -> PolicyService {
    PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "1.2.3"))
  }

  private func deny(_ host: String) -> NewRule {
    NewRule(
      definition: RuleDefinition(
        process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
        remote: .domain(DNSName(host)), ports: .only([PortRange(443)]), protocol: .tcp,
        direction: .outgoing, action: .deny, priority: .normal))
  }

  /// Every call of a process goes over one connection, so the service sees one session: the
  /// audit log groups the calls and the write limit counts them together.
  @Test func everyCallGoesOverOneKeptConnection() async throws {
    let endpoint = Endpoint(service: service())
    let client = ControlClient(transport: KeptXPCTransport(connect: endpoint.connect()))
    #expect(try await client.version().productVersion == "1.2.3")
    _ = try await client.status()
    let first = try await client.addRule(deny("a.example"))
    let second = try await client.addRule(deny("b.example"))
    #expect(first.rule?.createdBy == "tinybouncer-mcp")
    #expect(try await client.rules(query: RuleQuery()).count == 2)
    #expect(endpoint.accepted.withLock { $0 } == 1)
    let audit = try await client.audit(query: AuditQuery())
    let sessions = Set(audit.entries.map(\.actor.identity.session))
    #expect(sessions.count == 1)
    #expect(first.auditID != second.auditID)
  }

  /// Requests sent at once share the connection too.
  @Test(arguments: [false, true])
  func requestsSentAtOnceShareTheConnection(warm: Bool) async throws {
    let endpoint = Endpoint(service: service())
    let connects = Mutex(0)
    let connect = endpoint.connect()
    let client = ControlClient(
      transport: KeptXPCTransport { done in
        connects.withLock { $0 += 1 }
        connect(done)
      })
    // Cold, as an MCP server's first tool calls can be: they wait for one connect.
    if warm { _ = try await client.version() }
    try await withThrowingTaskGroup(of: Void.self) { group in
      for _ in 0..<8 { group.addTask { _ = try await client.status() } }
      try await group.waitForAll()
    }
    #expect(connects.withLock { $0 } == 1)
    #expect(endpoint.accepted.withLock { $0 } == 1)
    #expect(endpoint.handled.withLock { $0 } == (warm ? 9 : 8))
  }

  /// The door hands out the endpoint for the identifier and access asked for; every call then
  /// goes to that endpoint, after the door is closed too. Both must meet the requirement, here the
  /// test runner's own, as the tools require the extension's.
  @Test func theDoorLeadsToTheEndpointAskedFor() async throws {
    let endpoint = Endpoint(service: service())
    let door = DoorListener(endpoint: endpoint)
    let client = ControlClient(
      transport: KeptXPCTransport(
        connect: Door(
          identifier: "com.tinybouncer.mcp", access: "mcp", requirement: try ownRequirement(),
          makeDoor: door.connection
        ).connect))
    #expect(try await client.version().productVersion == "1.2.3")
    _ = try await client.status()
    _ = try await client.rules()
    #expect(door.asked.withLock { $0 } == [["com.tinybouncer.mcp", "mcp"]])
    #expect(endpoint.accepted.withLock { $0 } == 1)
    #expect(endpoint.handled.withLock { $0 } == 3)
  }

  /// A door with nothing for what the tool asked, or that the tool's requirement refuses, gets the
  /// tool nothing: `unavailable`, and no request reaches the endpoint. Only the first is a refusal
  /// the door answered; the second is no connection.
  @Test(arguments: [("command", true), ("mcp", false)])
  func aDoorThatLeadsNowhereIsUnavailable(access: String, satisfiable: Bool) async throws {
    let endpoint = Endpoint(service: service())
    let door = DoorListener(endpoint: endpoint, serves: ["com.tinybouncer.mcp", "mcp"])
    let failures = Mutex<[KeptXPCTransport.Failure]>([])
    let requirement =
      satisfiable
      ? try ownRequirement()
      : #"anchor apple generic and identifier "com.tinybouncer.app.extension" and certificate leaf[subject.OU] = "ABCDE12345""#
    let client = ControlClient(
      transport: KeptXPCTransport(
        timeout: .seconds(5), failed: { failure in failures.withLock { $0.append(failure) } },
        connect: Door(
          identifier: "com.tinybouncer.mcp", access: access, requirement: requirement,
          makeDoor: door.connection
        ).connect))
    await #expect(throws: ControlError.unavailable) { try await client.version() }
    #expect(endpoint.handled.withLock { $0 } == 0)
    switch (satisfiable, failures.withLock { $0.first }) {
    case (true, .refused?), (false, .noConnection?): break
    default: Issue.record("failed with \(failures.withLock { $0 })")
    }
  }

  /// No answer in time is `unavailable`, and the connection is dropped: the next request makes a
  /// new one rather than wait behind a stuck one.
  @Test func noAnswerInTimeIsUnavailableAndReconnects() async throws {
    let endpoint = Endpoint(service: nil)
    let failures = Mutex<[KeptXPCTransport.Failure]>([])
    let client = ControlClient(
      transport: KeptXPCTransport(
        timeout: .milliseconds(200),
        failed: { failure in failures.withLock { $0.append(failure) } },
        connect: endpoint.connect()))
    await #expect(throws: ControlError.unavailable) { try await client.status() }
    await #expect(throws: ControlError.unavailable) { try await client.status() }
    #expect(failures.withLock { $0 } == [.timedOut, .timedOut])
    #expect(endpoint.accepted.withLock { $0 } == 2)
  }

  /// The extension is replaced: its door and endpoints end and new ones serve. The kept
  /// connection is dropped when it ends, and the next call goes through the door again, onto one
  /// new connection, however many calls come at once.
  @Test func aReplacedExtensionIsReconnectedThroughTheDoor() async throws {
    let current = Mutex<(Endpoint, DoorListener)?>(nil)
    func start() {
      let endpoint = Endpoint(service: service())
      current.withLock { $0 = (endpoint, DoorListener(endpoint: endpoint)) }
    }
    start()
    let requirement = try ownRequirement()
    let client = ControlClient(
      transport: KeptXPCTransport(
        timeout: .seconds(5),
        connect: Door(
          identifier: "com.tinybouncer.mcp", access: "mcp", requirement: requirement,
          makeDoor: { current.withLock { $0! }.1.connection() }
        ).connect))
    #expect(try await client.version().productVersion == "1.2.3")
    let old = current.withLock { $0! }
    old.0.end()
    old.1.listener.invalidate()
    current.withLock { $0 = nil }
    start()
    let replacement = current.withLock { $0! }
    // Until the end of the old connection is noticed a call may find it dead; the next does not.
    var answered = false
    for _ in 0..<50 where !answered {
      answered = (try? await client.version()) != nil
      if !answered { try await Task.sleep(for: .milliseconds(50)) }
    }
    #expect(answered)
    try await withThrowingTaskGroup(of: Void.self) { group in
      for _ in 0..<4 { group.addTask { _ = try await client.status() } }
      try await group.waitForAll()
    }
    #expect(replacement.0.accepted.withLock { $0 } == 1)
    #expect(replacement.1.asked.withLock { $0.count } == 1)
  }

  /// A peer that fails the endpoint's requirement gets nothing: no request reaches the service,
  /// and the client says `unavailable`.
  @Test func aPeerThatFailsTheRequirementGetsNothing() async throws {
    let endpoint = Endpoint(
      service: service(),
      requirement:
        #"anchor apple generic and identifier "com.tinybouncer.cli" and certificate leaf[subject.OU] = "ABCDE12345""#
    )
    let client = ControlClient(
      transport: KeptXPCTransport(timeout: .seconds(5), connect: endpoint.connect()))
    await #expect(throws: ControlError.unavailable) { try await client.version() }
    #expect(endpoint.handled.withLock { $0 } == 0)
  }

  /// Not reaching the endpoint at all is `unavailable` too, with why for the log.
  @Test func noConnectionIsUnavailable() async throws {
    let failures = Mutex<[KeptXPCTransport.Failure]>([])
    let client = ControlClient(
      transport: KeptXPCTransport(
        failed: { failure in failures.withLock { $0.append(failure) } },
        connect: { done in done(.failure(.noConnection("the door has no endpoint for this tool"))) }
      ))
    await #expect(throws: ControlError.unavailable) { try await client.status() }
    #expect(failures.withLock { $0 } == [.noConnection("the door has no endpoint for this tool")])
  }

  /// The app is told only whether the extension refused it or was not reached: a door with no
  /// endpoint for it is a refusal, every other failure is not reaching it.
  @Test(
    arguments: [
      (KeptXPCTransport.Failure.refused, SystemReachFailure.refused),
      (.noConnection("the door ended"), .notReached),
      (.connection(4099), .notReached),
      (.ended, .notReached),
      (.emptyAnswer, .notReached),
      (.timedOut, .notReached),
    ])
  func theAppIsToldWhetherItWasRefused(
    failure: KeptXPCTransport.Failure, reach: SystemReachFailure
  ) {
    #expect(SystemReachFailure(failure) == reach)
  }
#endif
