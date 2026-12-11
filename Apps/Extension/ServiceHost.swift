import ControlAPI
import ExtensionLogic
import Foundation
import TinyBouncerService
import TinyBouncerStore
import os

/// The one `PolicyService` of the system extension, over the `SQLitePolicyStore` in the
/// extension's own sandbox container, made once at start on a background queue, never on the
/// flow path or the main thread.
///
/// Start-up is one sequence: `StoreProbe` makes the directory and logs what it finds, category
/// `store`, then the store is opened on the file the probe looked at (`StoreProbe.storePath`) and
/// the service made over it. A store that cannot be read leaves the service degraded, exactly as
/// `PolicyService.init(state:store:)` defines it, and the start is logged as a fault; nothing else
/// changes. A request that arrives before the service is made waits for it (`service()`) without
/// blocking a thread.
///
/// The store is in this extension's own sandbox container, under Application Support: only this
/// extension (and root) can reach it, and it is what a sandboxed process may always write. For a
/// system extension the container is under root's home, not the person's. The app group container
/// is only named in the log, to compare: as root it is also under root's home, so it would share
/// nothing with the app, which runs as the person.
///
/// The seam for the verdict path: `ServiceHost.shared.service()`, callable from any isolation, is
/// the policy this extension serves and the only one it has. The filter never awaits it: the
/// service publishes its `PolicySnapshot` at start and after each change to `FlowMonitor.policy`
/// (`publishToFilter`), and that is the only place the flow path's policy comes from.
final class ServiceHost: Sendable {
  static let directoryName = "Tiny Bouncer"
  /// Category `service`: the start, each connection and each call served (`ControlListener`).
  static let logger = Logger(subsystem: "com.tinybouncer", category: "service")

  /// The extension's one host, started the first time it is asked for, from any thread: `main`
  /// asks first, so the service is made at start.
  static let shared = start(
    productVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
      as? String ?? "unknown")

  private let ready = Eventually<PolicyService>()

  private init() {}

  /// Starts making the service in the background and returns at once.
  private static func start(productVersion: String) -> ServiceHost {
    let host = ServiceHost()
    DispatchQueue.global(qos: .utility).async {
      let service = makeService(productVersion: productVersion)
      Task {
        // Before anyone can answer an alert: the answer resumes the flows held for it.
        await service.onAlertAnswered { FlowMonitor.shared.alertAnswered($0) }
        host.ready.set(service)
        await logStarted(service)
      }
    }
    return host
  }

  /// The service, once it is made.
  func service() async -> PolicyService {
    await ready.value()
  }

  private static func makeService(productVersion: String) -> PolicyService {
    let storeLogger = Logger(subsystem: "com.tinybouncer", category: "store")
    // What the store does not hold yet: a new store starts in alert mode, filter running.
    let state = PolicyState(
      rules: [], builtIn: .shipped, filter: .running, mode: .alert, extensionHealth: .healthy,
      productVersion: productVersion)
    guard
      let support = FileManager.default.urls(
        for: .applicationSupportDirectory, in: .userDomainMask
      ).first
    else {
      storeLogger.error("Policy store not opened: no Application Support directory")
      // Not a directory, so the store cannot open it and the service runs degraded.
      return PolicyService(
        state: state, store: SQLitePolicyStore(at: "/dev/null/policy.sqlite"),
        publish: publishToFilter)
    }
    let probe = StoreProbe.run(directory: support.appending(path: directoryName).path)
    let refused =
      switch probe.outcome {
      case .loaded: false
      case .noDirectory, .refused: true
      }
    for (index, line) in probe.lines.enumerated() {
      let level: OSLogType = refused && index == probe.lines.count - 1 ? .error : .default
      storeLogger.log(level: level, "\(line, privacy: .public)")
    }
    storeLogger.log("\(groupContainerLine(), privacy: .public)")
    return PolicyService(
      state: state, store: SQLitePolicyStore(at: probe.storePath), publish: publishToFilter)
  }

  /// Hands each policy the service publishes to the flow path, which reads it without waiting.
  private static let publishToFilter: @Sendable (PolicyPublication) -> Void = {
    FlowMonitor.shared.policy.publish(
      FlowPolicy(snapshot: $0.snapshot, storeUnavailable: $0.storeIssue != nil))
  }

  /// Logs what the service serves, as the service itself answers.
  private static func logStarted(_ service: PolicyService) async {
    let caller = Caller(role: .reader, identity: .service(session: service.serviceSession))
    let status = await read(.getStatus, from: service, as: caller)
    let rules = await read(.listRules(RuleQuery()), from: service, as: caller)
    guard case .success(.status(let firewall)) = status else {
      logger.fault("Service started but did not answer getStatus")
      return
    }
    // The person's own rules: the built-in ones ship with the product and are not counted.
    let count: Int? =
      if case .success(.rules(let rules)) = rules { rules.count { $0.origin != .builtIn } } else {
        nil
      }
    let line = ServiceLog.started(status: firewall, rules: count)
    if line.degraded {
      logger.fault("\(line.text, privacy: .public)")
    } else {
      logger.log("\(line.text, privacy: .public)")
    }
  }

  private static func read(
    _ request: ControlRequest, from service: PolicyService, as caller: Caller
  ) async -> Result<ControlResponse, ControlError>? {
    guard let bytes = try? JSONEncoder().encode(RequestEnvelope(request)) else { return nil }
    let answer = await service.handle(bytes, caller: caller)
    return (try? JSONDecoder().decode(ResponseEnvelope.self, from: answer))?.result
  }

  /// Where the app group container is as this process sees it, by kind only. Asking for it may
  /// make the container's directory; nothing is written in it.
  private static func groupContainerLine() -> String {
    let keys = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
    guard let name = keys?["NEMachServiceName"] as? String, name.hasSuffix(".extension") else {
      return "App group container: no group in the Mach service name"
    }
    let group = String(name.dropLast(".extension".count))
    guard
      let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
    else { return "App group container: none" }
    let path = url.path(percentEncoded: false)
    return "App group container place=\(StoreProbe.place(of: path).rawValue)"
      + " home=\(StoreProbe.home(of: path).rawValue)"
  }
}
