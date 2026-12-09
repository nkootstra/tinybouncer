import ControlAPI
import Foundation
import TinyBouncerCore
import TinyBouncerService

/// The Control API as the CLI, the MCP server and the menu-bar app call it: one typed method per
/// call, each sending a request envelope through a `ControlTransport` and throwing the service's
/// `ControlError`.
public struct ControlClient: Sendable {
  /// The release every client built from this source reports: the CLI and the MCP server. No
  /// release has been made yet; set at the first one.
  package static let toolVersion = "0.0.0-dev"

  private let transport: any ControlTransport

  public init(transport: any ControlTransport) {
    self.transport = transport
  }

  /// The client an executable uses, chosen from its environment.
  ///
  /// With `TINYBOUNCER_FAKE=1` it talks to an in-process fake extension holding a fixed, fictional
  /// demo policy, as `caller`'s role. Otherwise every call fails with `ControlError.unavailable`
  /// until the transport to the real system extension exists.
  public init(environment: [String: String], caller: CallerKind) {
    if environment["TINYBOUNCER_FAKE"] == "1" {
      self.init(
        transport: InProcessTransport(service: PolicyService(state: .demo), role: caller.role))
    } else {
      self.init(transport: UnavailableTransport())
    }
  }

  public func status() async throws(ControlError) -> FirewallStatus {
    guard case .status(let status) = try await send(.getStatus) else { throw Self.wrongKind }
    return status
  }

  public func version() async throws(ControlError) -> ServiceVersion {
    guard case .version(let version) = try await send(.getVersion) else { throw Self.wrongKind }
    return version
  }

  public func capabilities() async throws(ControlError) -> ServiceCapabilities {
    guard case .capabilities(let capabilities) = try await send(.getCapabilities) else {
      throw Self.wrongKind
    }
    return capabilities
  }

  /// The rules that pass `query`, oldest first.
  public func rules(query: RuleQuery = RuleQuery()) async throws(ControlError) -> [Rule] {
    guard case .rules(let rules) = try await send(.listRules(query)) else { throw Self.wrongKind }
    return rules
  }

  /// Throws `ControlError.notFound` when no rule has `id`.
  public func rule(id: UUID) async throws(ControlError) -> Rule {
    guard case .rule(let rule) = try await send(.getRule(id: id)) else { throw Self.wrongKind }
    return rule
  }

  // The client cannot trust the service more than the service trusts it: an answer that does not
  // fit the request is an error, never a crash.
  private static let wrongKind = ControlError.invalidRequest(
    reason: "The service answered with a response of the wrong kind")

  private func send(_ request: ControlRequest) async throws(ControlError) -> ControlResponse {
    let bytes: Data
    do {
      bytes = try JSONEncoder().encode(RequestEnvelope(request))
    } catch {
      throw .invalidRequest(reason: "The request could not be encoded")
    }
    let reply = try await transport.send(bytes)
    let envelope: ResponseEnvelope
    do {
      envelope = try JSONDecoder().decode(ResponseEnvelope.self, from: reply)
    } catch let error as ControlError {
      throw error
    } catch {
      throw .invalidRequest(reason: "The service's answer is not a valid response envelope")
    }
    return try envelope.result.get()
  }
}

/// Which executable is calling, which fixes the role it gets.
public enum CallerKind: Hashable, Sendable, CaseIterable {
  /// The `tinybouncer` command-line tool.
  case cli
  /// The `tinybouncer-mcp` server.
  case mcp

  /// The MCP server is always an agent. The CLI is capped at agent until it can ask a person to
  /// confirm a higher role.
  public var role: CallerRole {
    switch self {
    case .cli, .mcp: .agent
    }
  }
}
