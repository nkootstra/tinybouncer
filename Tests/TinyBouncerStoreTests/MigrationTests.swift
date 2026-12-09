import Foundation
import Testing
import TinyBouncerStore

@Test(arguments: StoreKind.allCases)
func freshFileReachesTheLatestVersion(kind: StoreKind) throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    let database = try openReady(path, numberedSchema(kind, steps: 3))
    #expect(try integer(database, "PRAGMA user_version") == 3)
    #expect(try integer(database, "PRAGMA application_id") == Int64(kind.applicationID))
    #expect(
      try database.query("SELECT step FROM step_log ORDER BY step")
        == [[.integer(1)], [.integer(2)], [.integer(3)]])
    // A new file has nothing to back up.
    #expect(!FileManager.default.fileExists(atPath: path + StoreDatabase.backupSuffix))
  }
}

@Test func inMemoryDatabaseIsMigratedToo() throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(.history, steps: 2))
  #expect(try integer(database, "PRAGMA user_version") == 2)
  #expect(try integer(database, "PRAGMA application_id") == Int64(StoreKind.history.applicationID))
}

@Test func fileAtAnOlderVersionGetsOnlyTheLaterStepsAfterOneBackup() throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    let backup = path + StoreDatabase.backupSuffix
    _ = try openReady(path, numberedSchema(steps: 2))
    // Rerunning steps 1 and 2 would fail: their tables exist.
    let database = try openReady(path, numberedSchema(steps: 4))
    #expect(try integer(database, "PRAGMA user_version") == 4)
    #expect(
      try database.query("SELECT step FROM step_log ORDER BY step")
        == [[.integer(1)], [.integer(2)], [.integer(3)], [.integer(4)]])
    #expect(try readWithPlainSQLite(backup, "PRAGMA user_version") == 2)
    #expect(try readWithPlainSQLite(backup, "SELECT count(*) FROM step_log") == 2)
    #expect(try permissions(backup) == 0o600)

    // The next upgrade replaces the backup rather than adding another.
    _ = try openReady(path, numberedSchema(steps: 5))
    #expect(try readWithPlainSQLite(backup, "PRAGMA user_version") == 4)
    let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
    #expect(names.filter { $0.contains("backup") } == ["store.sqlite.backup"])
  }
}

@Test func openingAtTheLatestVersionChangesNothing() throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    _ = try openReady(path, numberedSchema(steps: 2))
    let database = try openReady(path, numberedSchema(steps: 2))
    #expect(try integer(database, "SELECT count(*) FROM step_log") == 2)
    #expect(!FileManager.default.fileExists(atPath: path + StoreDatabase.backupSuffix))
  }
}

/// Step 2 of each schema fails after changing the file, and after setting user_version itself.
/// The whole step must roll back, user_version included, leaving step 1 committed.
@Test(arguments: [
  (
    "throws",
    StoreMigration { database throws(StoreError) in
      try database.execute("CREATE TABLE half (id INTEGER PRIMARY KEY) STRICT")
      try database.execute("PRAGMA user_version = 99")
      throw StoreError.misuse("step failed on purpose")
    },
    StoreError.misuse("step failed on purpose")
  ),
  (
    "breaks a foreign key",
    StoreMigration { database throws(StoreError) in
      try database.execute(
        """
        CREATE TABLE half (
          id INTEGER PRIMARY KEY,
          parent INTEGER REFERENCES t1 (id) DEFERRABLE INITIALLY DEFERRED
        ) STRICT
        """)
      try database.execute("INSERT INTO half (id, parent) VALUES (1, 404)")
    },
    StoreError.foreignKeyViolation(table: "half")
  ),
  (
    "creates a table that is not STRICT",
    StoreMigration { database throws(StoreError) in
      try database.execute("CREATE TABLE half (id INTEGER PRIMARY KEY)")
    },
    StoreError.notStrict(table: "half")
  ),
])
func failingStepRollsBackWhole(name: String, step: StoreMigration, expected: StoreError) throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    let schema = StoreSchema(
      kind: .policy, migrations: numberedSchema(steps: 1).migrations + [step])
    #expect(throws: expected) {
      _ = try StoreDatabase.open(at: path, schema: schema, quickCheck: false)
    }
    #expect(try readWithPlainSQLite(path, "PRAGMA user_version") == 1)
    #expect(try readWithPlainSQLite(path, "SELECT count(*) FROM step_log") == 1)
    #expect(
      try readWithPlainSQLite(path, "SELECT count(*) FROM sqlite_schema WHERE name = 'half'") == 0)
  }
}
