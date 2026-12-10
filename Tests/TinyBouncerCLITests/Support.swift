import ControlAPI
import FakeExtension
import Foundation
import Synchronization
import Testing
import TinyBouncerCLI
import TinyBouncerClient
import TinyBouncerCore

/// Collects what the CLI writes to one stream.
final class Capture: Sendable {
  private let buffer = Mutex("")

  var text: String { buffer.withLock { $0 } }

  func append(_ text: String) {
    buffer.withLock { $0 += text }
  }
}

struct Outcome {
  var exitCode: Int32
  var stdout: String
  var stderr: String
}

/// One demo service for the tests that only read. A test that writes makes its own with
/// `ControlClient.fake(.cli)`, so its changes never reach another test's golden output.
let demo = ControlClient.fake(.cli)
let noExtension = ControlClient.system(.cli)

func invoke(
  _ arguments: [String], tool: CommandLineTool = .tinybouncer, client: ControlClient = demo,
  terminal: Bool = true, standardInput: Data = Data()
) async -> Outcome {
  await invoke(
    arguments, tool: tool, clients: { _ in client }, terminal: terminal,
    standardInput: standardInput)
}

/// Runs a command line with `clients` making the client it needs, as an executable does.
func invoke(
  _ arguments: [String], tool: CommandLineTool,
  clients: @escaping @Sendable (ClientNeed) -> ControlClient,
  terminal: Bool = true, standardInput: Data = Data()
) async -> Outcome {
  let stdout = Capture()
  let stderr = Capture()
  let console = Console(
    isTerminal: terminal, standardOutput: stdout.append, standardError: stderr.append,
    standardInput: { standardInput })
  let code = await run(
    arguments: arguments, console: console, tool: tool, client: clients,
    serveMCP: { _ in
      Issue.record("Only `tinybouncer mcp` serves MCP")
      return 1
    })
  return Outcome(exitCode: code, stdout: stdout.text, stderr: stderr.text)
}

/// What `tinybouncer-demo` makes for each command: a fake extension of its own, with the role
/// `--as` asked for.
let demoClients: @Sendable (ClientNeed) -> ControlClient = { .fake($0.kind, role: $0.demoRole) }

func decode<Value: Decodable>(_ type: Value.Type, from text: String) throws -> Value {
  try JSONDecoder().decode(type, from: Data(text.utf8))
}

func demoRuleID(_ last: Int) -> UUID {
  UUID(uuidString: String(format: "6F0C6E2A-0B1D-4B8E-9C11-%012d", last))!
}

/// Characters a terminal would act on: everything the CLI must escape. A newline ends a line the
/// CLI wrote itself.
func unsafeScalars(in text: String) -> [Unicode.Scalar] {
  text.unicodeScalars.filter {
    switch $0.properties.generalCategory {
    case .control: $0 != "\n"
    case .format, .lineSeparator, .paragraphSeparator: true
    default: false
    }
  }
}

/// The service on the other end of the transport, answering every request with the same result
/// and keeping every request envelope it was sent.
final class StubTransport: ControlTransport {
  let result: Result<ControlResponse, ControlError>
  private let sent = Mutex<[Data]>([])

  init(result: Result<ControlResponse, ControlError>) {
    self.result = result
  }

  var requests: [ControlRequest] {
    get throws {
      try sent.withLock { $0 }.map {
        try JSONDecoder().decode(RequestEnvelope.self, from: $0).request
      }
    }
  }

  func send(_ request: Data) async throws(ControlError) -> Data {
    sent.withLock { $0.append(request) }
    return try! JSONEncoder().encode(ResponseEnvelope(result))
  }
}

func stub(_ result: Result<ControlResponse, ControlError>) -> (ControlClient, StubTransport) {
  let transport = StubTransport(result: result)
  return (ControlClient(transport: transport), transport)
}

/// The service on the other end of the transport, answering each call with the result given for
/// it and `unavailable` to the rest, and keeping every request it was sent.
final class ScriptedTransport: ControlTransport {
  let results: [ControlCall: Result<ControlResponse, ControlError>]
  private let sent = Mutex<[ControlRequest]>([])

  init(_ results: [ControlCall: Result<ControlResponse, ControlError>]) {
    self.results = results
  }

  var requests: [ControlRequest] { sent.withLock { $0 } }

  func send(_ request: Data) async throws(ControlError) -> Data {
    guard let request = try? JSONDecoder().decode(RequestEnvelope.self, from: request).request
    else { throw .invalidRequest(reason: "Not a request") }
    sent.withLock { $0.append(request) }
    let result = results[request.call] ?? .failure(.unavailable)
    return try! JSONEncoder().encode(ResponseEnvelope(result))
  }
}

/// The repository's root, where the README and the examples it names live.
let repositoryRoot = URL(filePath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
