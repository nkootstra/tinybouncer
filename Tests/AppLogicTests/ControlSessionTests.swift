import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerClient
import TinyBouncerService

// Every session here runs over an in-process fake or a transport that fails on its own: nothing
// is ever sent to an extension running on this Mac.

/// The app as the extension serves it, `admin` of kind `app`, on a fake extension in this process.
func appClient(state: PolicyState = .demo) -> ControlClient {
  ControlClient.fake(
    Caller(
      role: .admin,
      identity: CallerIdentity(kind: .app, name: "Tiny Bouncer", session: UUID())),
    state: state)
}

/// A transport that never answers, telling the session why first, as the XPC transport does.
private struct Unreached: ControlTransport {
  let failure: SystemReachFailure
  let reachFailed: @Sendable (SystemReachFailure) -> Void

  func send(_ request: Data) async throws(ControlError) -> Data {
    reachFailed(failure)
    throw .unavailable
  }
}

@Test(arguments: [
  (ControlError.unavailable, SystemReachFailure?.none, ConnectionState.notReached),
  (.unavailable, .notReached, .notReached),
  (.unavailable, .refused, .refused),
  (.notPermitted(requiredRole: Open.known(CallerRole.editor)), nil, .refused),
  (.unsupportedVersion(requested: 1, supported: [2]), nil, .otherRelease),
  (.unsupportedCall(call: "listRules"), nil, .otherRelease),
  (.unrecognized(code: "newCode"), nil, .otherRelease),
  (.undecodableAnswer, nil, .otherRelease),
  (.storeUnavailable, nil, .connected),
  (.notPending(status: .known(.approved)), nil, .connected),
  (.invalidRequest(reason: "x"), nil, .connected),
  (.agentAccessOff, nil, .connected),
])
func eachFailureLeavesAPlainConnectionState(
  error: ControlError, reach: SystemReachFailure?, state: ConnectionState
) {
  #expect(ConnectionState(after: error, reach: reach) == state)
}

/// Every state the header can show says something, and each one that is not connected says what
/// it means.
@Test(arguments: [
  ConnectionState.checking, .connected, .notThisBuild, .notReached, .refused, .otherRelease,
])
func everyStateIsWorded(state: ConnectionState) {
  #expect(!state.headline.isEmpty)
  #expect((state.detail == nil) == [.checking, .connected].contains(state))
  #expect(state.isConnected == (state == .connected))
}

@Test func aSessionWithoutAClientSendsNothing() async {
  let session = ControlSession { _ in nil }
  #expect(session.connection == .notThisBuild)
  let result = await session.call { try await $0.status() }
  #expect(throws: ControlError.unavailable) { try result.get() }
  #expect(session.connection == .notThisBuild)
}

@Test func anAnsweredCallIsConnected() async throws {
  let session = ControlSession { _ in appClient() }
  #expect(session.connection == .checking)
  let status = try await session.call { try await $0.status() }.get()
  #expect(status.extensionHealth == .known(.healthy))
  #expect(session.connection == .connected)
}

@Test(arguments: [
  (SystemReachFailure.refused, ConnectionState.refused), (.notReached, .notReached),
])
func aCallWithNoAnswerSaysWhy(failure: SystemReachFailure, state: ConnectionState) async {
  let session = ControlSession { reachFailed in
    ControlClient(transport: Unreached(failure: failure, reachFailed: reachFailed))
  }
  _ = await session.call { try await $0.status() }
  #expect(session.connection == state)
}

/// What one call's transport said does not stick to the next: a refusal followed by an answer is
/// connected again.
@Test func aLaterAnswerClearsAnEarlierFailure() async throws {
  let session = ControlSession { _ in appClient() }
  _ = await session.call { _ -> Int in throw ControlError.unavailable }
  #expect(session.connection == .notReached)
  _ = try await session.call { try await $0.status() }.get()
  #expect(session.connection == .connected)
}
