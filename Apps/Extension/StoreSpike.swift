import Foundation
import TinyBouncerStore
import os

/// Opens the policy database once at start, on a background queue and never on the flow path,
/// and logs what `StoreProbe` found, category `store`, at the default level so the lines are kept.
/// Nothing is enforced from it yet: it shows whether this root, sandboxed process can keep the
/// store where the real extension will.
///
/// The store goes in this extension's own sandbox container, under Application Support: only
/// this extension (and root) can reach it, and it is what a sandboxed process may always write.
/// For a system extension the container is under root's home, not the person's. The app group
/// container is only named in the log, to compare: as root it is also under root's home, so it
/// would share nothing with the app, which runs as the person.
enum StoreSpike {
  static let directoryName = "Tiny Bouncer"

  static func start() {
    DispatchQueue.global(qos: .utility).async { run() }
  }

  private static func run() {
    let logger = Logger(subsystem: "com.tinybouncer", category: "store")
    guard
      let support = FileManager.default.urls(
        for: .applicationSupportDirectory, in: .userDomainMask
      ).first
    else {
      logger.error("Policy store not opened: no Application Support directory")
      return
    }
    let probe = StoreProbe.run(directory: support.appending(path: directoryName).path)
    let refused =
      switch probe.outcome {
      case .loaded: false
      case .noDirectory, .refused: true
      }
    for (index, line) in probe.lines.enumerated() {
      let level: OSLogType = refused && index == probe.lines.count - 1 ? .error : .default
      logger.log(level: level, "\(line, privacy: .public)")
    }
    logger.log("\(groupContainerLine(), privacy: .public)")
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
