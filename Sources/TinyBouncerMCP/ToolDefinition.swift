import ControlAPI
import ControlAPISchema
import Foundation
import TinyBouncerClient
import TinyBouncerCore
import UntrustedText

/// A tool the MCP server offers, as plain values: the MCP SDK stays inside `MCPServer`.
///
/// Each tool wraps exactly one Control API call, `call`, and its arguments are that call's
/// parameters. The server has no authority of its own; the service checks every call against the
/// `agent` role.
struct ToolDefinition: Sendable {
  /// MCP's tool annotations. Hints for the agent's client, not a security boundary.
  struct Annotations: Hashable, Sendable {
    var readOnly: Bool
    var destructive: Bool
    var idempotent: Bool
    var openWorld: Bool

    /// A tool that only reads: calling it again changes nothing, and it reaches only the firewall.
    static let readOnly = Annotations(
      readOnly: true, destructive: false, idempotent: true, openWorld: false)
  }

  var name: String
  /// The one Control API call the tool makes.
  var call: ControlCall
  var description: String
  var annotations: Annotations
  /// JSON Schema documents, as JSON.
  var inputSchema: Data
  var outputSchema: Data
  var run: @Sendable (ToolArguments, ControlClient) async throws(ControlError) -> ToolResult

  /// - Parameter parameters: A description of each of the call's parameters, for the input schema.
  init(
    name: String, call: ControlCall, description: String, annotations: Annotations,
    parameters: [String: String] = [:],
    run: @escaping @Sendable (ToolArguments, ControlClient) async throws(ControlError) -> ToolResult
  ) {
    self.name = name
    self.call = call
    self.description = description
    self.annotations = annotations
    self.inputSchema = parametersSchema(of: call, descriptions: parameters)
    self.outputSchema = answerSchema(of: call)
    self.run = run
  }

  static let all: [ToolDefinition] = [
    .getStatus, .listRules, .getRule, .listProposals, .getProposal, .listAudit, .explainVerdict,
    .exportRules, .addRule, .updateRule, .removeRule, .importRules, .setMode, .pauseFilter,
    .resumeFilter,
  ]

  /// Runs the tool named `name` with `arguments`, the JSON object the agent sent, or returns nil
  /// when there is no such tool.
  static func call(_ name: String, arguments: Data, client: ControlClient) async -> ToolResult? {
    guard let tool = all.first(where: { $0.name == name }) else { return nil }
    do throws(ControlError) {
      return try await tool.run(ToolArguments(json: arguments), client)
    } catch {
      return .failure(error)
    }
  }
}

/// The arguments of a tool call, read as strictly as the Control API reads a request: a key the
/// call does not define, an explicit `null` or a value of the wrong type is `invalidRequest`.
struct ToolArguments: Sendable {
  private let members: [String: JSONValue]

  init(json: Data) throws(ControlError) {
    guard let members = try? JSONDecoder().decode([String: JSONValue].self, from: json) else {
      throw .invalidRequest(reason: "the arguments must be a JSON object")
    }
    self.members = members
  }

  /// The arguments as `type`, such as a query whose criteria they are.
  func decode<Value: Decodable>(_ type: Value.Type) throws(ControlError) -> Value {
    try Self.decode(type, from: members)
  }

  /// What a tool throws if `request(_:)` ever returned another call than the one it was given.
  static let notThisCall = ControlError.invalidRequest(reason: "the arguments are not this tool's")

  /// The arguments as the parameters of `call`: the request the tool sends.
  func request(_ call: ControlCall) throws(ControlError) -> ControlRequest {
    // The tool decides the call; an agent's `call` would otherwise replace it.
    guard members["call"] == nil else { throw .invalidRequest(reason: "unknown argument call") }
    var request = members
    request["call"] = .string(call.rawValue)
    return try Self.decode(ControlRequest.self, from: request)
  }

  private static func decode<Value: Decodable>(
    _ type: Value.Type, from members: [String: JSONValue]
  )
    throws(ControlError) -> Value
  {
    do {
      return try JSONDecoder().decode(type, from: JSONEncoder().encode(members))
    } catch let error as ControlError {
      throw error
    } catch {
      throw .invalidRequest(reason: reason(for: error))
    }
  }

  /// What is wrong with the arguments, naming the argument but never echoing the decoder's
  /// message, which differs by platform and can repeat what was sent.
  private static func reason(for error: any Error) -> String {
    // A rules file refuses another format or version itself, at a path inside the file, which
    // only import_rules's `file` holds; its reasons are its own fixed sentences.
    if let error = error as? RulesFileError {
      return "argument file" + (error.path.isEmpty ? "" : ".\(error.path)") + ": " + error.reason
    }
    guard let error = error as? DecodingError else { return "the arguments could not be read" }
    switch error {
    case .keyNotFound(let key, let context):
      return "missing argument \(path(context.codingPath + [key]))"
    case .typeMismatch(_, let context):
      return "argument \(path(context.codingPath)) has the wrong type"
    case .valueNotFound(_, let context):
      return "argument \(path(context.codingPath)) is null; leave it out instead"
    case .dataCorrupted(let context) where context.underlyingError is UnknownKey:
      return "unknown argument \(path(context.codingPath))"
    case .dataCorrupted(let context) where context.underlyingError is CodeID.Refusal:
      return "argument \(path(context.codingPath)) is not a code ID: write \(CodeID.forms)"
    case .dataCorrupted(let context):
      return "argument \(path(context.codingPath)) has a value this tool does not accept"
    @unknown default:
      return "the arguments could not be read"
    }
  }

  /// Such as `set.definition.ports[0]`.
  private static func path(_ keys: [any CodingKey]) -> String {
    let text = keys.reduce(into: "") { text, key in
      if let index = key.intValue {
        text += "[\(index)]"
      } else {
        text += (text.isEmpty ? "" : ".") + key.stringValue
      }
    }
    return text.isEmpty ? "(the arguments)" : text
  }
}

/// What a tool call returns, before the SDK turns it into an MCP result.
struct ToolResult: Hashable, Sendable {
  /// A JSON object matching the tool's output schema, with the values exactly as the Control API
  /// returned them; nil for an error.
  var structuredContent: Data?
  /// For clients that ignore structured content. Escaped and length-capped, because it repeats
  /// attacker-controlled values.
  var text: String
  var isError: Bool

  /// The Control API's answer as structured content, and `text` for clients that read only text.
  static func answer(_ value: some Encodable, text: String) throws(ControlError) -> ToolResult {
    guard let structured = try? JSONEncoder().encode(value) else {
      throw .invalidRequest(reason: "The answer could not be encoded as JSON")
    }
    return ToolResult(structuredContent: structured, text: text, isError: false)
  }

  /// A Control API error as a result the agent can read: its code and what to do about it.
  static func failure(_ error: ControlError) -> ToolResult {
    let (code, sentence) = explanation(of: error)
    return ToolResult(structuredContent: nil, text: "Error \(code): \(sentence)\n", isError: true)
  }

  private static func explanation(of error: ControlError) -> (code: String, sentence: String) {
    switch error {
    case .notPermitted(let role):
      (
        "notPermitted",
        "this needs the \(TerminalText.sanitized(role.shown(\.rawValue))) role and this server "
          + "runs as an agent, so ask a person to make the change in Tiny Bouncer."
      )
    case .notFound:
      ("notFound", "nothing has that id.")
    case .alreadyExists(let ruleID):
      (
        "alreadyExists",
        "rule \(ruleID.uuidString) already has this definition, so nothing was added."
      )
    case .revisionConflict(let current):
      (
        "revisionConflict",
        "the rule changed since it was read and is at revision \(current) now; read it again "
          + "before deciding."
      )
    case .notPending(let status):
      (
        "notPending",
        "the proposal is \(TerminalText.sanitized(status.shown(\.rawValue))) already, so nothing "
          + "was changed."
      )
    case .tooManyProposals:
      (
        "tooManyProposals",
        "too many proposals are waiting for a person; a person must approve or reject some in "
          + "Tiny Bouncer before more can be filed."
      )
    case .invalidRequest(let reason):
      // Longer than a cell: an import's reasons name two rules, or counts.
      (
        "invalidRequest",
        "the request was refused: \(TerminalText.sanitized(reason, limit: 300))."
      )
    case .unavailable:
      // No hint about demo data: an agent that switched to it would report it as real.
      (
        "unavailable",
        "the Tiny Bouncer extension is not running. A person must start Tiny Bouncer."
      )
    case .storeUnavailable:
      (
        "storeUnavailable",
        "Tiny Bouncer is running but cannot save changes, so nothing was changed; reads still "
          + "work. A person must fix Tiny Bouncer's storage."
      )
    case .agentAccessOff:
      (
        "agentAccessOff",
        "a person turned agent access off in Tiny Bouncer, so it answers no call from this "
          + "server. Stop calling Tiny Bouncer tools and tell the user; only a person can turn "
          + "it on again."
      )
    case .rateLimited(let retryAt, let retryAfter):
      (
        "rateLimited",
        "this agent made as many changes as Tiny Bouncer allows in a minute, so nothing was "
          + "changed. Stop calling tools that change or dry-run the policy until "
          + "\(retryAt.formatted(.iso8601)), \(retryAfter) seconds from now; retrying sooner "
          + "is refused too."
      )
    case .unsupportedVersion:
      (
        "unsupportedVersion",
        "this server and the Tiny Bouncer extension speak different Control API versions; a "
          + "person must install matching releases."
      )
    case .unsupportedCall(let call):
      (
        "unsupportedCall",
        "the Tiny Bouncer extension does not know the call \(TerminalText.sanitized(call)); a "
          + "person must install matching releases."
      )
    case .unrecognized(let code):
      // The code comes from the service unchecked, so it is shown escaped, never as the code.
      (
        "unrecognized",
        "the Tiny Bouncer extension answered with an error this server does not know "
          + "(\(TerminalText.sanitized(code))); a person must install matching releases."
      )
    case .undecodableAnswer:
      (
        "undecodableAnswer",
        "this server could not read the Tiny Bouncer extension's answer, which may come from a "
          + "newer release; a person must install matching releases."
      )
    }
  }
}
