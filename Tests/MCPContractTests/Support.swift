import ControlAPI
import FakeExtension
import Foundation
import MCP
import SchemaValidation
import Synchronization
import Testing
import TinyBouncerClient
import TinyBouncerMCP
import TinyBouncerService

let demo = ControlClient.fake(.mcp)
let noExtension = ControlClient.system(.mcp)

/// A real SDK client connected in-process to the server, as an agent sees it.
func connect(
  to client: ControlClient, servesDemoData: Bool = false, as name: String = "contract-tests",
  version: String = "1"
) async throws -> (Client, Initialize.Result) {
  let (agentSide, serverSide) = await InMemoryTransport.createConnectedPair()
  try await MCPServer(client: client, servesDemoData: servesDemoData).start(on: serverSide)
  let agent = Client(name: name, version: version)
  let initialized = try await agent.connect(transport: agentSide)
  return (agent, initialized)
}

/// `Client.send` keeps `structuredContent`, which the `callTool` returning a tuple drops.
func call(
  _ name: String, arguments: [String: Value]? = nil, on client: ControlClient
) async throws -> CallTool.Result {
  let (agent, _) = try await connect(to: client)
  return try await agent.send(CallTool.request(.init(name: name, arguments: arguments))).value
}

func text(of result: CallTool.Result) -> String? {
  guard result.content.count == 1, case .text(let text, _, _) = result.content[0] else {
    return nil
  }
  return text
}

/// The structured content of `result` read as the Control API type `type`.
func structured<Answer: Decodable>(_ type: Answer.Type, in result: CallTool.Result) throws
  -> Answer
{
  let structured = try #require(result.structuredContent)
  return try JSONDecoder().decode(type, from: JSONEncoder().encode(structured))
}

/// JSON with sorted keys, two-space indentation and `"key": value`, so equal values print the
/// same text whatever order an object came in, on every platform.
func canonical(_ json: Data) throws -> String {
  try printed(JSONDecoder().decode(Value.self, from: json), indent: "") + "\n"
}

private func printed(_ value: Value, indent: String) throws -> String {
  let inner = indent + "  "
  switch value {
  case .array(let elements) where !elements.isEmpty:
    return try "[\n"
      + elements.map { try inner + printed($0, indent: inner) }.joined(separator: ",\n")
      + "\n\(indent)]"
  case .object(let members) where !members.isEmpty:
    return try "{\n"
      + members.keys.sorted().map { key in
        try inner + printed(.string(key), indent: inner) + ": "
          + printed(members[key]!, indent: inner)
      }.joined(separator: ",\n") + "\n\(indent)}"
  case .array: return "[]"
  case .object: return "{}"
  default:
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    return String(decoding: try encoder.encode(value), as: UTF8.self)
  }
}

/// The tools the server lists, by name.
func listedTools() async throws -> [String: Tool] {
  let (agent, _) = try await connect(to: demo)
  let tools = try await agent.send(ListTools.request(.init())).value.tools
  return Dictionary(uniqueKeysWithValues: tools.map { ($0.name, $0) })
}

/// A validator for `schema`, as the server lists it.
func validator(for schema: Value?) throws -> SchemaValidator {
  try SchemaValidator(schema: JSON(JSONEncoder().encode(try #require(schema))))
}

/// Throws unless `value` matches `schema`.
func validate(_ value: Value?, against schema: Value?) throws {
  try validator(for: schema).validate(JSON(JSONEncoder().encode(try #require(value))))
}

/// Whether `text` holds no character that could move a terminal's cursor, change its state,
/// reorder text or start a line other than with a newline.
func isEscaped(_ text: String) -> Bool {
  text.unicodeScalars.allSatisfy {
    switch $0.properties.generalCategory {
    case .control: $0 == "\n"
    case .format, .lineSeparator, .paragraphSeparator: false
    default: true
    }
  }
}

extension Value {
  /// This object with `value` under `key`.
  func adding(_ key: String, _ value: Value) -> Value {
    guard case .object(var members) = self else { return self }
    members[key] = value
    return .object(members)
  }
}

/// The moment a `deterministic` service reads from its clock, always.
let fixedNow = Date(timeIntervalSince1970: 1_767_312_000)

/// The demo policy with filtering paused until long after any test, so a resume has something to
/// end.
let pausedDemo = PolicyState(
  rules: PolicyState.demo.rules, filter: .paused(until: Date(timeIntervalSince1970: 4_070_908_800)),
  mode: .alert, extensionHealth: .healthy, productVersion: "1.0")
let fixedSession = UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000301")!

/// A client of a fake extension serving `state` with a fixed clock and ids counting up from
/// `00000000-0000-4000-8000-000000000001`, as the `mcp` caller in `fixedSession`, so text that
/// shows dates and ids can be compared whole.
func deterministic(_ state: PolicyState = .demo) -> ControlClient {
  let issued = Mutex(0)
  let service = PolicyService(
    state: state, now: { fixedNow },
    newID: {
      let next = issued.withLock {
        $0 += 1
        return $0
      }
      return UUID(uuidString: "00000000-0000-4000-8000-\(String(format: "%012d", next))")!
    },
    serviceSession: UUID(uuidString: "6F0C6E2A-0B1D-4B8E-9C11-000000000302")!)
  return ControlClient(
    transport: InProcessTransport(
      service: service, caller: CallerKind.mcp.fakeCaller(session: fixedSession)))
}

struct CannedTransport: ControlTransport {
  let reply: String

  func send(_ request: Data) async throws(ControlError) -> Data {
    Data(reply.utf8)
  }
}

struct StubTransport: ControlTransport {
  let result: Result<ControlResponse, ControlError>

  func send(_ request: Data) async throws(ControlError) -> Data {
    try! JSONEncoder().encode(ResponseEnvelope(result))
  }
}

/// Passes requests on to the fake extension and keeps every request envelope it carried.
final class RecordingTransport: ControlTransport {
  private let inner: InProcessTransport
  private let sent = Mutex<[Data]>([])

  init(state: PolicyState = .demo) {
    inner = InProcessTransport(
      service: PolicyService(state: state), caller: CallerKind.mcp.fakeCaller(session: UUID()))
  }

  var envelopes: [RequestEnvelope] {
    get throws {
      try sent.withLock { $0 }.map { try JSONDecoder().decode(RequestEnvelope.self, from: $0) }
    }
  }

  func send(_ request: Data) async throws(ControlError) -> Data {
    sent.withLock { $0.append(request) }
    return try await inner.send(request)
  }
}
