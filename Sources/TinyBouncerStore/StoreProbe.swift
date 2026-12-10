import Foundation
import TinyBouncerService
import UntrustedText

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#endif

/// What opening the policy database in a directory found, in lines for a log: where the directory
/// is (its kind, never its path, which can name a person), the owner, mode and kind of the
/// directory and the file, what the store's own checks made of the file, what it holds, and how
/// long opening and loading took.
///
/// The system extension runs it once at start, off the flow path, so a real install reports
/// whether a root, sandboxed process can keep the store where it chose to. Nothing is enforced
/// from it, and it changes nothing but creating the directory and the store's own file.
///
/// The store's checks are those of `StoreDatabase.open`: the file is created with mode 0600 and
/// without following a symbolic link, SQLite opens it with `SQLITE_OPEN_NOFOLLOW`, which refuses a
/// symbolic link anywhere in the path, and the file must be this store's kind at a version it
/// knows and pass `quick_check`. Which one refused is in `outcome`. The store does not check an
/// owner or a mode it did not set; `directory` and `file` report them so the log shows both.
public struct StoreProbe: Hashable, Sendable {
  /// The kind of directory the store is in.
  public enum Place: String, Hashable, Sendable {
    /// A sandbox container, `…/Library/Containers/<bundle id>/Data/…`.
    case container
    /// An app group container, `…/Library/Group Containers/<group>/…`.
    case groupContainer
    case other
  }

  /// Whose home the directory is in.
  public enum Home: String, Hashable, Sendable {
    /// root's, `/private/var/root`, where a system extension's containers are.
    case root
    /// A person's, under `/Users`.
    case user
    case other
  }

  /// How the directory's path compared with its resolved form.
  public enum Resolution: Hashable, Sendable {
    /// No symbolic link in it: the store got the path as given.
    case same
    /// A symbolic link in it, which the store refuses, so the store got the resolved path.
    case linked
    /// `realpath` failed with `errno`; the store got the path as given and decides itself.
    case failed(errno: Int32)

    var text: String {
      switch self {
      case .same: "yes"
      case .linked: "no"
      case .failed(let code): "failed(errno \(code))"
      }
    }
  }

  /// What `lstat` found at a path.
  public struct Facts: Hashable, Sendable {
    public enum Kind: String, Hashable, Sendable {
      case regular, directory, symbolicLink, other
    }

    public var owner: UInt32
    /// The permission bits, such as 0o600.
    public var mode: UInt32
    public var kind: Kind

    public init(owner: UInt32, mode: UInt32, kind: Kind) {
      self.owner = owner
      self.mode = mode
      self.kind = kind
    }

    /// The facts at `path`, not following a symbolic link, or nil when there is nothing there or
    /// it cannot be read.
    public static func read(_ path: String) -> Facts? {
      var status = stat()
      guard lstat(path, &status) == 0 else { return nil }
      let mode = UInt32(status.st_mode)
      let kind: Kind =
        switch mode & UInt32(S_IFMT) {
        case UInt32(S_IFREG): .regular
        case UInt32(S_IFDIR): .directory
        case UInt32(S_IFLNK): .symbolicLink
        default: .other
        }
      return Facts(owner: UInt32(status.st_uid), mode: mode & 0o7777, kind: kind)
    }

    var text: String {
      "owner=\(owner) mode=\(String(mode, radix: 8)) kind=\(kind.rawValue)"
    }
  }

  /// What came of opening and loading the store.
  public enum Outcome: Hashable, Sendable {
    /// The directory could not be made or resolved; `errno` says why. The store was not opened.
    case noDirectory(operation: String, errno: Int32)
    /// The store opened and loaded.
    case loaded(
      schemaVersion: Int, rules: Int, proposals: Int, auditEntries: Int, unreadableAudit: Int)
    /// The store refused the file, or loading it failed.
    case refused(PolicyStoreIssue)
  }

  public var place: Place
  public var home: Home
  public var resolution: Resolution
  /// Whether this run made the directory.
  public var createdDirectory: Bool
  /// The effective user id of the process.
  public var effectiveUser: UInt32
  public var directory: Facts?
  public var file: Facts?
  public var outcome: Outcome
  /// How long opening, loading and counting took, in milliseconds; nil when the store was not
  /// opened.
  public var milliseconds: Int64?
  /// Where the policy database is: in the resolved directory when it could be resolved, so the
  /// service opens the store after the probe on the very file the probe looked at. When the
  /// directory could not be made, the file under it as given, which the store cannot open. Never
  /// in `lines`, as a path can name a person.
  public var storePath: String

  public init(
    place: Place, home: Home, resolution: Resolution, createdDirectory: Bool,
    effectiveUser: UInt32, directory: Facts?, file: Facts?, outcome: Outcome,
    milliseconds: Int64?, storePath: String
  ) {
    self.place = place
    self.home = home
    self.resolution = resolution
    self.createdDirectory = createdDirectory
    self.effectiveUser = effectiveUser
    self.directory = directory
    self.file = file
    self.outcome = outcome
    self.milliseconds = milliseconds
    self.storePath = storePath
  }

  /// The name of the policy database file in its directory.
  public static let fileName = "policy.sqlite"

  /// Makes `directory` (mode 0700) unless it exists, resolves it, and opens, loads and counts the
  /// policy database `fileName` in it. Only missing directories are made, from the deepest that
  /// exists down, so nothing above it is touched: a sandbox may refuse even looking there.
  public static func run(directory: String) -> StoreProbe {
    var probe = StoreProbe(
      place: place(of: directory), home: home(of: directory), resolution: .same,
      createdDirectory: false, effectiveUser: UInt32(geteuid()), directory: nil, file: nil,
      outcome: .noDirectory(operation: "mkdir", errno: 0), milliseconds: nil,
      storePath: directory + "/" + fileName)
    switch makeDirectory(directory) {
    case .success(let created): probe.createdDirectory = created
    case .failure(let failure):
      probe.outcome = .noDirectory(operation: "mkdir", errno: failure.code)
      return probe
    }
    var resolved = directory
    if let pointer = realpath(directory, nil) {
      resolved = String(cString: pointer)
      free(pointer)
      probe.resolution = resolved == directory ? .same : .linked
    } else {
      probe.resolution = .failed(errno: errno)
    }
    probe.place = place(of: resolved)
    probe.home = home(of: resolved)
    probe.directory = Facts.read(resolved)
    let path = resolved + "/" + fileName
    probe.storePath = path

    let clock = ContinuousClock()
    let start = clock.now
    let store = SQLitePolicyStore(at: path)
    do {
      let stored = try store.load()
      let census = try store.census()
      probe.outcome = .loaded(
        schemaVersion: census.schemaVersion, rules: stored.rules.count,
        proposals: stored.proposals.count, auditEntries: census.auditEntries,
        unreadableAudit: stored.unreadableAuditEntries)
    } catch {
      probe.outcome = .refused(error)
    }
    probe.milliseconds = milliseconds(start.duration(to: clock.now))
    probe.file = Facts.read(path)
    return probe
  }

  /// The lines to log, every value in them safe to make public: no path, and the store's reason,
  /// which can quote the file, escaped and cut short.
  public var lines: [String] {
    var lines = [
      "Policy store place=\(place.rawValue) home=\(home.rawValue)"
        + " resolved=\(resolution.text)"
        + " created=\(createdDirectory ? "yes" : "no") euid=\(effectiveUser)",
      "Policy store files: directory \(directory?.text ?? "none"); file \(file?.text ?? "none")",
    ]
    let time = milliseconds.map { " ms=\($0)" } ?? ""
    switch outcome {
    case .noDirectory(let operation, let code):
      lines.append("Policy store not opened: \(operation) failed, errno \(code)")
    case .loaded(let version, let rules, let proposals, let audit, let unreadable):
      lines.append(
        "Policy store loaded: schema=\(version) rules=\(rules) proposals=\(proposals)"
          + " audit=\(audit) unreadableAudit=\(unreadable)\(time)")
    case .refused(.notOurs):
      lines.append("Policy store refused: notOurs\(time)")
    case .refused(.newer(let version)):
      lines.append("Policy store refused: newer schema=\(version)\(time)")
    case .refused(.unreadable(let reason)):
      lines.append(
        "Policy store refused: unreadable reason=\(TerminalText.sanitized(reason, limit: 300))"
          + time)
    }
    return lines
  }

  private struct MakeFailure: Error {
    let code: Int32
  }

  /// Makes `path`, mode 0700, and any missing parent: whether it was made now, or the `errno` of
  /// the `mkdir` that failed. An existing directory is not looked at above `path`.
  private static func makeDirectory(_ path: String) -> Result<Bool, MakeFailure> {
    if mkdir(path, 0o700) == 0 { return .success(true) }
    let code = errno
    if code == EEXIST { return .success(false) }
    guard code == ENOENT else { return .failure(MakeFailure(code: code)) }
    let parent = String(path[..<(path.lastIndex(of: "/") ?? path.startIndex)])
    guard !parent.isEmpty else { return .failure(MakeFailure(code: code)) }
    if case .failure(let failure) = makeDirectory(parent) { return .failure(failure) }
    if mkdir(path, 0o700) == 0 { return .success(true) }
    return errno == EEXIST ? .success(false) : .failure(MakeFailure(code: errno))
  }

  public static func place(of path: String) -> Place {
    if path.contains("/Library/Group Containers/") { return .groupContainer }
    if path.contains("/Library/Containers/") { return .container }
    return .other
  }

  public static func home(of path: String) -> Home {
    if path.hasPrefix("/private/var/root/") || path.hasPrefix("/var/root/") { return .root }
    if path.hasPrefix("/Users/") || path.hasPrefix("/home/") { return .user }
    return .other
  }

  private static func milliseconds(_ duration: Duration) -> Int64 {
    let (seconds, attoseconds) = duration.components
    return seconds * 1000 + attoseconds / 1_000_000_000_000_000
  }
}
