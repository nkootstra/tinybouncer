import AppLogic
import ExtensionLogic
import Foundation
import Synchronization
import TinyBouncerClient

/// Waits for the extension to say its connection alerts changed, over the app's own endpoint of
/// the extension (`FlowLogService`), on one connection kept between waits. A wait is answered with
/// the alerts' revision, which the caller names the next time; what the alerts are comes from the
/// Control API. While a wait is open the extension holds flows for the app to answer, so a wait
/// that failed or ended is followed by the next at once, and the extension counts the app gone a
/// few seconds after the last.
///
/// Not the Control API: no caller can reach this but the app's own signature, which the endpoint's
/// requirement checks; and nothing here decides anything.
final class AlertWakeClient: Sendable {
  /// A little over the extension's longest wait, so the extension answers first.
  private static let timeout: TimeInterval = 35
  private let kept = Mutex<Link?>(nil)

  /// A connection, which the system allows to be used from any thread.
  private struct Link: @unchecked Sendable {
    let connection: NSXPCConnection
  }

  /// The revision once it is not `since`, or nil when the extension did not answer: not running,
  /// from an older release, or the connection ended. `since` -1 asks for the current one.
  func wait(since: Int) async -> Int? {
    guard let link = await connection() else { return nil }
    return await withCheckedContinuation { continuation in
      let once = Once(continuation)
      let proxy = link.connection.remoteObjectProxyWithErrorHandler { _ in
        self.drop(link)
        once.finish(nil)
      }
      guard let service = proxy as? FlowLogService else {
        drop(link)
        return once.finish(nil)
      }
      service.waitForAlertChange(since: since) { once.finish($0) }
      DispatchQueue.global().asyncAfter(deadline: .now() + Self.timeout) {
        self.drop(link)
        once.finish(nil)
      }
    }
  }

  /// The kept connection, made first when there is none: through the door, which hands the app
  /// its endpoint.
  private func connection() async -> Link? {
    if let current = kept.withLock({ $0 }) { return current }
    guard let name = FlowLogClient.machServiceName() else { return nil }
    let made: Link? = await withCheckedContinuation { continuation in
      let once = Once(continuation)
      let door = Link(connection: NSXPCConnection(machServiceName: name, options: []))
      door.connection.remoteObjectInterface = NSXPCInterface(with: ExtensionDoorService.self)
      door.connection.invalidationHandler = { once.finish(nil) }
      door.connection.resume()
      let proxy = door.connection.remoteObjectProxyWithErrorHandler { _ in once.finish(nil) }
      guard let service = proxy as? ExtensionDoorService else {
        door.connection.invalidate()
        return once.finish(nil)
      }
      service.endpoint(forIdentifier: PeerRequirement.appIdentifier) { endpoint in
        door.connection.invalidate()
        guard let endpoint else { return once.finish(nil) }
        let link = Link(connection: NSXPCConnection(listenerEndpoint: endpoint))
        link.connection.remoteObjectInterface = NSXPCInterface(with: FlowLogService.self)
        link.connection.invalidationHandler = { self.forget(link) }
        link.connection.interruptionHandler = { self.forget(link) }
        link.connection.resume()
        once.finish(link)
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + 5) { once.finish(nil) }
    }
    guard let made else { return nil }
    kept.withLock { $0 = made }
    return made
  }

  private func forget(_ link: Link) {
    kept.withLock { current in
      if current?.connection === link.connection { current = nil }
    }
  }

  private func drop(_ link: Link) {
    forget(link)
    link.connection.invalidate()
  }

  /// Resumes the continuation with the first value only.
  private final class Once<Value: Sendable>: Sendable {
    private let state: Mutex<CheckedContinuation<Value?, Never>?>

    init(_ continuation: CheckedContinuation<Value?, Never>) {
      state = Mutex(continuation)
    }

    func finish(_ value: Value?) {
      state.withLock { $0.take() }?.resume(returning: value)
    }
  }
}
