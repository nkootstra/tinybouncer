import AppLogic
import ExtensionLogic
import Foundation
import Observation
import Synchronization
import TinyBouncerClient

/// The recent flows the system extension reports, fetched over XPC when the person clicks
/// Refresh or opens the menu-bar item; never polled. A failure is said in plain words and changes
/// nothing else in the app.
@MainActor
@Observable
final class RecentFlowsModel {
  private(set) var rows: [FlowColumns] = []
  /// The programs hidden from the table in this session; never saved.
  private(set) var hidden = HiddenApps()
  private(set) var counters: [String] = []
  /// The counters as last read, for the menu-bar item; nil until read.
  private(set) var latestCounters: FlowCounters?
  private(set) var message: String? = "Click Refresh to ask the extension for its recent flows."
  private(set) var isRefreshing = false
  /// The enforcement stage read since the app last connected (`StageReading`); nil until then.
  private(set) var stageReading = StageReading()
  var stage: EnforcementStage? { stageReading.stage }

  func hide(_ row: FlowColumns) { hidden.hide(row) }

  func showHidden() { hidden.showAll() }

  func connectionChanged(to connection: ConnectionState) {
    stageReading.connectionChanged(to: connection)
  }

  func refresh() {
    guard !isRefreshing else { return }
    isRefreshing = true
    Task {
      let result = await FlowLogClient.fetch()
      isRefreshing = false
      switch result {
      case .success(let snapshot):
        rows = snapshot.records.enumerated().map { index, record in
          FlowColumns(record, id: index)
        }
        counters = FlowLine.counters(snapshot.counters)
        latestCounters = snapshot.counters
        stageReading.read(snapshot.records)
        message = rows.isEmpty ? "The extension has seen no flows yet." : nil
      case .failure(let failure):
        message = StatusText.capped(failure.sentence)
      }
    }
  }
}

/// Asks the system extension for its recent flows over the Mach service it serves, one connection
/// per request, closed once it answers.
enum FlowLogClient {
  enum Failure: Error {
    case noServiceName
    case noEndpoint
    case connection(domain: String, code: Int)
    case timedOut
    case emptyAnswer
    case snapshot(FlowSnapshotError)

    var sentence: String {
      switch self {
      case .noServiceName:
        "Could not read the extension's service name from the app bundle."
      case .noEndpoint:
        "The extension does not serve recent flows to this app. Install this build's extension."
      case .connection(let domain, let code):
        "Could not reach the extension (\(domain) \(code)). It answers only once it is installed"
          + " and running; the filter itself is not affected."
      case .timedOut:
        "The extension did not answer within \(Int(FlowLogClient.timeout)) seconds."
      case .emptyAnswer:
        "The extension could not put its recent flows into words."
      case .snapshot(.otherVersion(let version)):
        "The extension is from another build (format \(version), this app reads"
          + " \(FlowSnapshot.currentVersion)). Install this build's extension."
      case .snapshot:
        "The extension's answer could not be read."
      }
    }
  }

  static let timeout: TimeInterval = 5
  static let extensionBundleName = "com.tinybouncer.app.extension.systemextension"

  static func fetch() async -> Result<FlowSnapshot, Failure> {
    guard let name = machServiceName() else { return .failure(.noServiceName) }
    return await withCheckedContinuation { continuation in
      let once = Once(continuation)
      // The door hands out the recent-flows endpoint, which only this app passes (`PeerDoor`).
      let door = NSXPCConnection(machServiceName: name, options: [])
      door.remoteObjectInterface = NSXPCInterface(with: ExtensionDoorService.self)
      once.keep(door)
      door.invalidationHandler = {
        once.finish(.failure(.connection(domain: NSCocoaErrorDomain, code: 4099)))
      }
      door.resume()
      let doorProxy = door.remoteObjectProxyWithErrorHandler { error in
        let error = error as NSError
        once.finish(.failure(.connection(domain: error.domain, code: error.code)))
      }
      guard let doorService = doorProxy as? ExtensionDoorService else {
        once.finish(.failure(.connection(domain: NSCocoaErrorDomain, code: 4099)))
        return
      }
      doorService.endpoint(forIdentifier: PeerRequirement.appIdentifier) { endpoint in
        guard let endpoint else { return once.finish(.failure(.noEndpoint)) }
        let connection = NSXPCConnection(listenerEndpoint: endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: FlowLogService.self)
        once.keep(connection)
        connection.invalidationHandler = {
          once.finish(.failure(.connection(domain: NSCocoaErrorDomain, code: 4099)))
        }
        connection.resume()
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
          let error = error as NSError
          once.finish(.failure(.connection(domain: error.domain, code: error.code)))
        }
        guard let service = proxy as? FlowLogService else {
          once.finish(.failure(.connection(domain: NSCocoaErrorDomain, code: 4099)))
          return
        }
        service.recentFlows { data in
          guard !data.isEmpty else { return once.finish(.failure(.emptyAnswer)) }
          do throws(FlowSnapshotError) {
            once.finish(.success(try FlowSnapshot.decoded(from: data)))
          } catch {
            once.finish(.failure(.snapshot(error)))
          }
        }
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
        once.finish(.failure(.timedOut))
      }
    }
  }

  /// The Mach service name the embedded extension declares under `NEMachServiceName`; the system
  /// registers that name for the extension.
  static func machServiceName() -> String? {
    let url = Bundle.main.bundleURL.appending(
      path: "Contents/Library/SystemExtensions/\(extensionBundleName)")
    let keys = Bundle(url: url)?.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
    return keys?["NEMachServiceName"] as? String
  }

  /// Resumes the continuation with the first result only, then closes every connection kept.
  /// Unchecked only for the connections: NSXPCConnection may be used from any thread, and they
  /// are only invalidated here.
  private final class Once: @unchecked Sendable {
    private let state: Mutex<CheckedContinuation<Result<FlowSnapshot, Failure>, Never>?>
    /// Kept until `finish`, which invalidates them all; guarded by `lock`.
    private var connections: [NSXPCConnection] = []
    private let lock = NSLock()

    init(_ continuation: CheckedContinuation<Result<FlowSnapshot, Failure>, Never>) {
      state = Mutex(continuation)
    }

    func keep(_ connection: NSXPCConnection) {
      lock.withLock { connections.append(connection) }
    }

    func finish(_ result: Result<FlowSnapshot, Failure>) {
      guard let continuation = state.withLock({ $0.take() }) else { return }
      let kept = lock.withLock { connections }
      for connection in kept { connection.invalidate() }
      continuation.resume(returning: result)
    }
  }
}
