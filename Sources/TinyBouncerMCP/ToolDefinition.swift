import ControlAPI
import Foundation
import TinyBouncerClient
import UntrustedText

/// A tool the MCP server offers, as plain values: the MCP SDK stays inside `MCPServer`.
///
/// Each tool wraps exactly one Control API call. The server has no authority of its own; the
/// service checks every call against the `agent` role.
struct ToolDefinition: Sendable {
  /// MCP's tool annotations. Hints for the agent's client, not a security boundary.
  struct Annotations: Hashable, Sendable {
    var readOnly: Bool
    var destructive: Bool
    var idempotent: Bool
    var openWorld: Bool
  }

  var name: String
  var description: String
  var annotations: Annotations
  /// JSON Schema documents, as JSON.
  var inputSchema: Data
  var outputSchema: Data
  var call: @Sendable (ControlClient) async throws(ControlError) -> ToolResult

  static let all: [ToolDefinition] = [.getStatus]

  /// Runs the tool named `name`, or returns nil when there is no such tool.
  static func call(_ name: String, hasArguments: Bool, client: ControlClient) async -> ToolResult? {
    guard let tool = all.first(where: { $0.name == name }) else { return nil }
    do throws(ControlError) {
      // Every tool so far takes no arguments; refusing them keeps a typo from being ignored.
      guard !hasArguments else { throw .invalidRequest(reason: "\(name) takes no arguments") }
      return try await tool.call(client)
    } catch {
      return .failure(error)
    }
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
      ("invalidRequest", "the request was refused: \(TerminalText.sanitized(reason)).")
    case .unavailable:
      // No hint about demo data: an agent that switched to it would report it as real.
      (
        "unavailable",
        "the Tiny Bouncer extension is not running. A person must start Tiny Bouncer."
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
