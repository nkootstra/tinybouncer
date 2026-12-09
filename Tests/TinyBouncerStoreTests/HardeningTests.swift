import Foundation
import Testing
import TinyBouncerStore

/// Every setting the store applies, read back from a reopened file so the values stored in the
/// file (auto_vacuum, journal_mode) are checked as well as the per-connection ones.
@Test(arguments: [
  (
    StoreKind.policy,
    [
      "synchronous": "2", "fullfsync": "1", "checkpoint_fullfsync": "1", "secure_delete": "1",
      "auto_vacuum": "0",
    ]
  ),
  (
    StoreKind.history,
    [
      "synchronous": "1", "fullfsync": "0", "checkpoint_fullfsync": "1", "secure_delete": "2",
      "auto_vacuum": "2",
    ]
  ),
])
func everySettingIsAppliedAndReadBack(kind: StoreKind, durability: [String: String]) throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    let schema = numberedSchema(kind, steps: 1)
    _ = try openReady(path, schema)
    let database = try openReady(path, schema)
    let expected =
      [
        "foreign_keys": "1", "trusted_schema": "0", "cell_size_check": "1", "mmap_size": "0",
        "busy_timeout": "5000", "journal_mode": "wal",
      ].merging(durability) { first, _ in first }
    for (name, value) in expected.sorted(by: { $0.key < $1.key }) {
      let row = try database.query("PRAGMA \(name)").first?.first
      let actual: String? =
        switch row {
        case .integer(let number): "\(number)"
        case .text(let text): text
        default: nil
        }
      #expect(actual == value, "PRAGMA \(name)")
    }
    for option in SQLiteSwitch.allCases {
      #expect(try database.isOn(option) == (option == .defensive), "\(option)")
    }
  }
}

@Test func defensiveModeRefusesWritingTheSchemaTable() throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(steps: 1))
  // The pragma itself is accepted; defensive mode makes it have no effect.
  try database.execute("PRAGMA writable_schema = ON")
  #expect(throws: StoreError.self) {
    try database.execute("UPDATE sqlite_schema SET sql = 'CREATE TABLE x (y)' WHERE name = 't1'")
  }
  #expect(
    try text(database, "SELECT sql FROM sqlite_schema WHERE name = 't1'")?.contains("t1") == true)
}

@Test func doubleQuotedStringIsAnIdentifierNotALiteral() throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(steps: 1))
  #expect(throws: StoreError.self) { try database.query("SELECT \"not a column\"") }
  #expect(throws: StoreError.self) {
    try database.execute("CREATE TABLE quoted (a TEXT CHECK (a != \"value\")) STRICT")
  }
  #expect(try text(database, "SELECT 'a literal'") == "a literal")
}

@Test(arguments: [
  "CREATE TRIGGER t1_insert AFTER INSERT ON t1 BEGIN SELECT 1; END",
  "CREATE TEMP TRIGGER t1_insert AFTER INSERT ON t1 BEGIN SELECT 1; END",
  "CREATE VIEW v AS SELECT id FROM t1",
  "CREATE TEMP VIEW v AS SELECT id FROM t1",
])
func triggersAndViewsCannotBeCreated(sql: String) throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(steps: 1))
  #expect {
    try database.execute(sql)
  } throws: { error in
    (error as? StoreError)?.primarySQLiteCode == 23  // SQLITE_AUTH
  }
  #expect(try integer(database, "SELECT count(*) FROM sqlite_schema WHERE type != 'table'") == 0)
  #expect(
    try integer(database, "SELECT count(*) FROM sqlite_temp_schema WHERE type != 'table'") == 0)
}

@Test func extensionsCannotBeLoadedFromSQL() throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(steps: 1))
  #expect(throws: StoreError.self) { try database.query("SELECT load_extension('missing')") }
}

@Test func onlyOneStatementIsPreparedAtATime() throws {
  let database = try StoreDatabase.openInMemory(schema: numberedSchema(steps: 1))
  #expect(throws: StoreError.misuse("more than one SQL statement")) {
    try database.execute("INSERT INTO t1 (id) VALUES (1); DROP TABLE t1")
  }
  #expect(try integer(database, "SELECT count(*) FROM t1") == 0)
}
