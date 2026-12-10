import AppLogic
import ControlAPI
import Foundation
import Observation
import TinyBouncerClient

/// What the app shows of the Control API the system extension serves, read through one
/// `ControlSession` for the app's whole life. A thin client: it reads what the service says and
/// sends what the person asks for, one call each; every decision is the service's.
@MainActor
@Observable
final class PolicyModel {
  /// The app's one client: nil, and nothing ever sent, unless this is the app signed by a team.
  private let session = ControlSession { reachFailed in ControlClient.app(reachFailed: reachFailed)
  }

  private(set) var connection: ConnectionState
  private(set) var status: FirewallStatus?
  private(set) var isRefreshing = false

  init() {
    connection = session.connection
  }

  /// Reads the status again; the connection state follows from the answer.
  func refresh() async {
    guard !isRefreshing else { return }
    isRefreshing = true
    defer { isRefreshing = false }
    let answer = await session.call { client in try await client.status() }
    connection = session.connection
    switch answer {
    case .success(let status): self.status = status
    case .failure: if !connection.isConnected { status = nil }
    }
  }
}
