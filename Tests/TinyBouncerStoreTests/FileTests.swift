import Foundation
import Testing
import TinyBouncerStore

@Test func databaseAndItsJournalFilesAreReadableByTheOwnerOnly() throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    // SQLite alone would create these 0644 under the usual umask of 022. The umask is not
    // changed here: it is per process, and the tests run in parallel.
    let database = try openReady(path, numberedSchema(steps: 1))
    try database.execute("INSERT INTO t1 (id) VALUES (1)")
    for file in [path, path + "-wal", path + "-shm"] {
      #expect(try permissions(file) == 0o600, "\(file)")
    }
    withExtendedLifetime(database) {}
  }
}

@Test func backupIsReadableByTheOwnerOnly() throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    _ = try openReady(path, numberedSchema(steps: 1))
    _ = try openReady(path, numberedSchema(steps: 2))
    #expect(try permissions(path + StoreDatabase.backupSuffix) == 0o600)
  }
}

@Test(arguments: [true, false])
func symbolicLinkIsRefused(targetExists: Bool) throws {
  try withTemporaryDirectory { directory throws in
    let target = directory.appendingPathComponent("target.sqlite").path
    let link = directory.appendingPathComponent("link.sqlite").path
    if targetExists {
      _ = try openReady(target, numberedSchema(steps: 1))
    }
    try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
    let before = FileManager.default.contents(atPath: target)
    #expect {
      _ = try StoreDatabase.open(at: link, schema: numberedSchema(steps: 2), quickCheck: false)
    } throws: { error in
      // SQLITE_CANTOPEN_SYMLINK
      guard case .sqlite(1550, _) = error as? StoreError else { return false }
      return true
    }
    #expect(FileManager.default.contents(atPath: target) == before)
    #expect(FileManager.default.fileExists(atPath: target) == targetExists)
  }
}
