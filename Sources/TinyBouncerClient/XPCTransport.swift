#if os(macOS)
  import ControlAPI
  import Foundation
  import Security
  import Synchronization
  import os

  extension SystemEndpoint {
    /// Logs, category `client`, why this process does or does not connect and how a request
    /// ended. Not connecting is at debug level, so SwiftPM builds and test runs stay quiet.
    static let logger = Logger(subsystem: "com.tinybouncer", category: "client")

    /// The transport to the extension for this process, or nil when it is not a tool the app
    /// embeds: see `machServiceName(teamID:signingIdentifier:executablePath:)`. It asks to be
    /// served as `kind` (`access(for:)`).
    static func transportForThisProcess(_ kind: CallerKind) -> (any ControlTransport)? {
      let signature = ownSignature()
      let executable = Bundle.main.executablePath.flatMap(resolved)
      guard
        let name = machServiceName(
          teamID: signature?.teamID, signingIdentifier: signature?.identifier,
          executablePath: executable),
        let teamID = signature?.teamID, let identifier = signature?.identifier,
        let requirement = extensionRequirement(teamID: teamID)
      else {
        logger.debug(
          "Not an embedded tool: team=\(signature?.teamID != nil ? "set" : "none", privacy: .public) identifier=\(signature?.identifier ?? "none", privacy: .public) inAppBundle=\(executable.map(isInAppBundle) ?? false, privacy: .public)"
        )
        return nil
      }
      let access = access(for: kind)
      logger.log(
        "Connecting as \(identifier, privacy: .public) access=\(access, privacy: .public) to \(name, privacy: .public)"
      )
      return OnlyCallsTransport(
        servedCalls,
        to: XPCTransport(
          machServiceName: name, identifier: identifier, access: access, requirement: requirement))
    }

    /// The team and signing identifier this process's own code is signed with, as its signature
    /// says; the extension checks them again before it answers.
    private static func ownSignature() -> (teamID: String?, identifier: String?)? {
      var code: SecCode?
      guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
      var staticCode: SecStaticCode?
      guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
        return nil
      }
      var information: CFDictionary?
      guard
        SecCodeCopySigningInformation(
          staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
          == errSecSuccess,
        let information = information as? [String: Any]
      else { return nil }
      return (
        information[kSecCodeInfoTeamIdentifier as String] as? String,
        information[kSecCodeInfoIdentifier as String] as? String
      )
    }

    private static func resolved(_ path: String) -> String? {
      guard let pointer = realpath(path, nil) else { return nil }
      defer { free(pointer) }
      return String(cString: pointer)
    }
  }

  /// Sends each request to the extension: asks the door on its Mach service for the endpoint of
  /// `identifier` as `access`, then sends the request there. Both must meet `requirement`, the
  /// extension's. Any failure to get an answer, a timeout included, is `unavailable`, and is
  /// logged.
  struct XPCTransport: ControlTransport {
    static let timeout: TimeInterval = 10

    let machServiceName: String
    let identifier: String
    let access: String
    let requirement: String

    func send(_ request: Data) async throws(ControlError) -> Data {
      let result: Result<Data, Failure> = await withCheckedContinuation { continuation in
        let once = Once(continuation)
        let door = NSXPCConnection(machServiceName: machServiceName, options: [])
        door.remoteObjectInterface = NSXPCInterface(with: ExtensionDoorService.self)
        door.setCodeSigningRequirement(requirement)
        once.keep(door)
        door.invalidationHandler = { once.finish(.failure(.doorEnded)) }
        door.resume()
        let doorProxy = door.remoteObjectProxyWithErrorHandler { error in
          once.finish(.failure(.door((error as NSError).code)))
        }
        guard let doorService = doorProxy as? ExtensionDoorService else {
          return once.finish(.failure(.door(0)))
        }
        doorService.controlEndpoint(forIdentifier: identifier, access: access) {
          [requirement] endpoint in
          guard let endpoint else { return once.finish(.failure(.noEndpoint)) }
          let connection = NSXPCConnection(listenerEndpoint: endpoint)
          connection.remoteObjectInterface = NSXPCInterface(with: ControlXPCService.self)
          connection.setCodeSigningRequirement(requirement)
          once.keep(connection)
          connection.invalidationHandler = { once.finish(.failure(.endpointEnded)) }
          connection.resume()
          let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            once.finish(.failure(.endpoint((error as NSError).code)))
          }
          guard let service = proxy as? ControlXPCService else {
            return once.finish(.failure(.endpoint(0)))
          }
          service.handle(request) { answer in
            once.finish(answer.isEmpty ? .failure(.emptyAnswer) : .success(answer))
          }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + Self.timeout) {
          once.finish(.failure(.timedOut))
        }
      }
      switch result {
      case .success(let answer):
        SystemEndpoint.logger.log("Answered, \(answer.count, privacy: .public) bytes")
        return answer
      case .failure(let failure):
        SystemEndpoint.logger.error("No answer: \(failure.text, privacy: .public)")
        throw .unavailable
      }
    }

    /// Why a request got no answer, for the log.
    enum Failure: Error {
      case door(Int)
      case doorEnded
      case noEndpoint
      case endpoint(Int)
      case endpointEnded
      case emptyAnswer
      case timedOut

      var text: String {
        switch self {
        case .door(let code): "the door connection failed, code \(code)"
        case .doorEnded: "the door connection ended; the extension may not run or refused this tool"
        case .noEndpoint: "the door has no endpoint for this tool"
        case .endpoint(let code): "the endpoint connection failed, code \(code)"
        case .endpointEnded: "the endpoint connection ended; a requirement may have failed"
        case .emptyAnswer: "the answer was empty"
        case .timedOut: "no answer within \(Int(XPCTransport.timeout)) seconds"
        }
      }
    }

    /// Resumes the continuation with the first result only, then closes every connection kept.
    /// Unchecked only for the connections: NSXPCConnection may be used from any thread, and they
    /// are only invalidated here.
    private final class Once: @unchecked Sendable {
      private let state: Mutex<CheckedContinuation<Result<Data, Failure>, Never>?>
      /// Kept until `finish`, which invalidates them all; guarded by `lock`.
      private var connections: [NSXPCConnection] = []
      private let lock = NSLock()

      init(_ continuation: CheckedContinuation<Result<Data, Failure>, Never>) {
        state = Mutex(continuation)
      }

      func keep(_ connection: NSXPCConnection) {
        lock.withLock { connections.append(connection) }
      }

      func finish(_ result: Result<Data, Failure>) {
        guard let continuation = state.withLock({ $0.take() }) else { return }
        let kept = lock.withLock { connections }
        for connection in kept { connection.invalidate() }
        continuation.resume(returning: result)
      }
    }
  }
#endif
