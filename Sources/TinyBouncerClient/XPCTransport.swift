#if os(macOS)
  import ControlAPI
  import Foundation
  import Security
  import Synchronization
  import os

  extension SystemEndpoint {
    /// Logs, category `client`, why this process does or does not connect and why a request got
    /// no answer. Not connecting is at debug level, so SwiftPM builds and test runs stay quiet.
    static let logger = Logger(subsystem: "com.tinybouncer", category: "client")

    /// The transport to the extension for this process, or nil when it is not a tool the app
    /// embeds: see `machServiceName(teamID:signingIdentifier:executablePath:allowed:)`. It asks
    /// to be served as `kind` (`access(for:)`) and keeps one connection for every call
    /// (`KeptXPCTransport`).
    static func transportForThisProcess(_ kind: CallerKind) -> (any ControlTransport)? {
      transport(allowed: signingIdentifiers, access: access(for: kind), what: "an embedded tool")
    }

    /// The transport to the extension for the app, or nil when this process is not the app
    /// signed by a team, in an app bundle. It asks to be served as `appAccess`, and tells
    /// `reachFailed` why a request got no answer.
    static func transportForTheApp(
      reachFailed: @escaping @Sendable (SystemReachFailure) -> Void
    ) -> (any ControlTransport)? {
      transport(allowed: [appIdentifier], access: appAccess, what: "the app") { failure in
        reachFailed(SystemReachFailure(failure))
      }
    }

    private static func transport(
      allowed: Set<String>, access: String, what: String,
      failed: @escaping @Sendable (KeptXPCTransport.Failure) -> Void = { _ in }
    ) -> (any ControlTransport)? {
      let signature = ownSignature()
      let executable = Bundle.main.executablePath.flatMap(resolved)
      guard
        let name = machServiceName(
          teamID: signature?.teamID, signingIdentifier: signature?.identifier,
          executablePath: executable, allowed: allowed),
        let teamID = signature?.teamID, let identifier = signature?.identifier,
        let requirement = extensionRequirement(teamID: teamID)
      else {
        logger.debug(
          "Not \(what, privacy: .public): team=\(signature?.teamID != nil ? "set" : "none", privacy: .public) identifier=\(signature?.identifier ?? "none", privacy: .public) inAppBundle=\(executable.map(isInAppBundle) ?? false, privacy: .public)"
        )
        return nil
      }
      logger.log(
        "Connecting as \(identifier, privacy: .public) access=\(access, privacy: .public) to \(name, privacy: .public)"
      )
      let door = Door(identifier: identifier, access: access, requirement: requirement) {
        NSXPCConnection(machServiceName: name, options: [])
      }
      return KeptXPCTransport(
        failed: { failure in
          logger.error("No answer: \(failure.text, privacy: .public)")
          failed(failure)
        },
        connect: door.connect)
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

  /// Makes the connection to the extension's Control API endpoint: asks the door, the connection
  /// `makeDoor` makes, the one to the extension's Mach service, for the endpoint of `identifier`
  /// as `access`, then connects to it. Both connections must meet `requirement`, the
  /// extension's; the door's is closed once it answered.
  package struct Door: Sendable {
    let identifier: String
    let access: String
    let requirement: String
    let makeDoor: @Sendable () -> NSXPCConnection

    package init(
      identifier: String, access: String, requirement: String,
      makeDoor: @escaping @Sendable () -> NSXPCConnection
    ) {
      self.identifier = identifier
      self.access = access
      self.requirement = requirement
      self.makeDoor = makeDoor
    }

    package func connect(
      _ done: @escaping @Sendable (Result<NSXPCConnection, KeptXPCTransport.Failure>) -> Void
    ) {
      let once = DoorOnce(done)
      let door = makeDoor()
      door.remoteObjectInterface = NSXPCInterface(with: ExtensionDoorService.self)
      door.setCodeSigningRequirement(requirement)
      once.keep(door)
      // Invalidated: the system found no such service, or the extension did not meet the
      // requirement, or the extension ended the connection. Interrupted: it ended after it
      // was made. They are told apart so the log says which.
      door.invalidationHandler = {
        once.finish(
          .failure(
            .noConnection(
              "the door was invalidated; the extension may not run, did not meet the requirement or refused this tool"
            )))
      }
      door.interruptionHandler = {
        once.finish(
          .failure(.noConnection("the door was interrupted; the extension's process ended")))
      }
      door.resume()
      let proxy = door.remoteObjectProxyWithErrorHandler { error in
        once.finish(
          .failure(
            .noConnection(
              "the door failed, \((error as NSError).domain) code \((error as NSError).code)")))
      }
      guard let service = proxy as? ExtensionDoorService else {
        return once.finish(.failure(.noConnection("the door has no service")))
      }
      service.controlEndpoint(forIdentifier: identifier, access: access) {
        [requirement] endpoint in
        guard let endpoint else { return once.finish(.failure(.refused)) }
        let connection = NSXPCConnection(listenerEndpoint: endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: ControlXPCService.self)
        connection.setCodeSigningRequirement(requirement)
        once.finish(.success(connection))
      }
    }
  }

  /// Hands on the first result only, then closes the door. Unchecked only for the door:
  /// NSXPCConnection may be used from any thread, and it is only invalidated here.
  private final class DoorOnce: @unchecked Sendable {
    private let done:
      Mutex<(@Sendable (Result<NSXPCConnection, KeptXPCTransport.Failure>) -> Void)?>
    private var door: NSXPCConnection?
    private let lock = NSLock()

    init(_ done: @escaping @Sendable (Result<NSXPCConnection, KeptXPCTransport.Failure>) -> Void) {
      self.done = Mutex(done)
    }

    func keep(_ door: NSXPCConnection) {
      lock.withLock { self.door = door }
    }

    func finish(_ result: Result<NSXPCConnection, KeptXPCTransport.Failure>) {
      guard let done = done.withLock({ $0.take() }) else {
        if case .success(let spare) = result { spare.invalidate() }
        return
      }
      let door = lock.withLock { self.door }
      door?.invalidationHandler = nil
      door?.invalidate()
      done(result)
    }
  }
#endif
