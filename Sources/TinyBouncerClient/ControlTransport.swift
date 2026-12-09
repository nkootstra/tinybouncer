import ControlAPI
import Foundation

/// Carries an encoded request envelope to the service and brings back the encoded response
/// envelope. Failing to reach the service is `ControlError.unavailable`.
public protocol ControlTransport: Sendable {
  func send(_ request: Data) async throws(ControlError) -> Data
}

/// Stands in for the system extension transport, which does not exist yet.
struct UnavailableTransport: ControlTransport {
  func send(_ request: Data) async throws(ControlError) -> Data {
    throw .unavailable
  }
}
