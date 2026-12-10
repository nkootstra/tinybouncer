import Foundation
import Testing
import TinyBouncerService
import TinyBouncerStore

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#endif

@Test(
  arguments: [
    (
      "/private/var/root/Library/Containers/com.tinybouncer.app.extension/Data/Library",
      StoreProbe.Place.container, StoreProbe.Home.root
    ),
    ("/private/var/root/Library/Group Containers/T.com.tinybouncer", .groupContainer, .root),
    ("/Users/someone/Library/Group Containers/T.com.tinybouncer", .groupContainer, .user),
    ("/Users/someone/Library/Containers/com.tinybouncer.app/Data", .container, .user),
    ("/Library/Application Support/Tiny Bouncer", .other, .other),
    ("/private/var/rootless/Library/Containers/x", .container, .other),
  ] as [(String, StoreProbe.Place, StoreProbe.Home)])
func theDirectoryIsNamedByItsKindAndHome(
  path: String, place: StoreProbe.Place, home: StoreProbe.Home
) {
  #expect(StoreProbe.place(of: path) == place)
  #expect(StoreProbe.home(of: path) == home)
}

/// A new directory is made private, the store is opened, loaded and counted in it, and no line
/// names the path.
@Test func aNewDirectoryGetsAnEmptyStoreAtTheLatestSchema() throws {
  try withTemporaryDirectory { root throws in
    let directory = root.appendingPathComponent("a/b").path
    let probe = StoreProbe.run(directory: directory)
    let owner = UInt32(geteuid())
    #expect(probe.createdDirectory)
    #expect(probe.resolution == .same)
    #expect(probe.effectiveUser == owner)
    #expect(probe.directory == StoreProbe.Facts(owner: owner, mode: 0o700, kind: .directory))
    #expect(probe.file == StoreProbe.Facts(owner: owner, mode: 0o600, kind: .regular))
    #expect(
      probe.outcome
        == .loaded(
          schemaVersion: Int(SQLitePolicyStore.schema.latestVersion), rules: 0, proposals: 0,
          auditEntries: 0, unreadableAudit: 0))
    #expect(probe.milliseconds != nil)
    #expect(!probe.lines.contains { $0.contains(root.path) })
    #expect(probe.lines.last?.hasPrefix("Policy store loaded: schema=") == true)

    let again = StoreProbe.run(directory: directory)
    #expect(!again.createdDirectory)
    #expect(again.outcome == probe.outcome)
  }
}

/// The store gets the resolved path, as it refuses a symbolic link anywhere in it, and the probe
/// says the given one was not.
@Test func aDirectoryReachedThroughALinkIsResolved() throws {
  try withTemporaryDirectory { root throws in
    let real = root.appendingPathComponent("real").path
    let link = root.appendingPathComponent("link").path
    #expect(mkdir(real, 0o700) == 0)
    #expect(symlink(real, link) == 0)
    let probe = StoreProbe.run(directory: link)
    #expect(probe.resolution == .linked)
    #expect(!probe.createdDirectory)
    guard case .loaded = probe.outcome else {
      Issue.record("not loaded: \(probe.outcome)")
      return
    }
    #expect(FileManager.default.fileExists(atPath: real + "/" + StoreProbe.fileName))
    // The service opens the store at this path after the probe: the file the probe opened,
    // never through the link.
    #expect(probe.storePath.hasSuffix("/real/" + StoreProbe.fileName))
    #expect(FileManager.default.fileExists(atPath: probe.storePath))
  }
}

@Test func aFileOfAnotherProgramIsRefusedAndLeftAsItWas() throws {
  try withTemporaryDirectory { root throws in
    let file = root.appendingPathComponent(StoreProbe.fileName).path
    try writeWithPlainSQLite(file, "CREATE TABLE theirs (x)")
    let probe = StoreProbe.run(directory: root.path)
    #expect(probe.outcome == .refused(.notOurs))
    #expect(probe.lines.last?.hasPrefix("Policy store refused: notOurs ms=") == true)
    #expect(try readWithPlainSQLite(file, "SELECT count(*) FROM theirs") == 0)
  }
}

@Test func aDirectoryThatCannotBeMadeIsReportedWithItsErrno() throws {
  try withTemporaryDirectory { root throws in
    let file = root.appendingPathComponent("file").path
    #expect(FileManager.default.createFile(atPath: file, contents: Data()))
    let probe = StoreProbe.run(directory: file + "/store")
    #expect(probe.outcome == .noDirectory(operation: "mkdir", errno: ENOTDIR))
    #expect(probe.milliseconds == nil)
    #expect(probe.lines.last == "Policy store not opened: mkdir failed, errno \(ENOTDIR)")
    // A store opened where the probe points cannot be loaded, so a service over it is degraded.
    #expect(probe.storePath == file + "/store/" + StoreProbe.fileName)
    #expect(throws: PolicyStoreIssue.self) { try SQLitePolicyStore(at: probe.storePath).load() }
  }
}

/// The store's reason can quote the file, so what reaches the log cannot act on a terminal.
@Test func theReasonIsEscaped() {
  let probe = StoreProbe(
    place: .container, home: .root, resolution: .same, createdDirectory: false,
    effectiveUser: 0, directory: nil, file: nil,
    outcome: .refused(.unreadable(reason: "bad\u{1B}[2J row")), milliseconds: 3,
    storePath: "/Users/someone/policy.sqlite")
  #expect(
    probe.lines == [
      "Policy store place=container home=root resolved=yes created=no euid=0",
      "Policy store files: directory none; file none",
      #"Policy store refused: unreadable reason=bad\u{1B}[2J row ms=3"#,
    ])
}
